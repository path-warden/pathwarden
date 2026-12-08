use super::{
    catalog::{self, Kind, Target},
    policy::{self, List},
    Governance,
};
use crate::okta::identity::{ExternalSubject, SubjectDisposition, SubjectStore};
use pw_backend::Condition;
use pw_errs::{Error, Result};
use pw_rbac::RoleStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};
mod roster;

mod inventory;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PortalCommand {
    Discover {
        upstream_id: String,
    },
    Request {
        upstream_id: String,
        kind: Kind,
        id: String,
        reason: String,
        expires_at: u64,
    },
    Launch {
        upstream_id: String,
        kind: Kind,
        id: String,
    },
    Withdraw {
        kind: Kind,
        id: String,
        upstream_id: String,
        expected_version: u64,
        reason: String,
    },
}
#[derive(Deserialize, Clone)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReviewCommand {
    Pending {
        kind: Kind,
        id: String,
    },
    Approved {
        kind: Kind,
        id: String,
    },
    Members {
        kind: Kind,
        id: String,
    },
    Remove {
        kind: Kind,
        id: String,
        upstream_id: String,
        expected_version: u64,
        reason: String,
    },
    Certify {
        kind: Kind,
        id: String,
        upstream_id: String,
        expected_version: u64,
        reason: String,
    },
    Decide {
        kind: Kind,
        id: String,
        upstream_id: String,
        approve: bool,
        reason: String,
        expected_version: u64,
    },
}
#[derive(Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Status {
    Pending,
    Approved,
    Denied,
    Withdrawn,
}
#[derive(Deserialize, Serialize)]
pub(super) struct Request {
    pub(super) upstream_id: String,
    pub(super) requester: String,
    pub(super) denial_generation: u64,
    pub(super) version: u64,
    pub(super) policy_version: u64,
    pub(super) scope_version: u64,
    pub(super) reason: String,
    pub(super) expires_at: u64,
    pub(super) status: Status,
    pub(super) reviewer: Option<String>,
    pub(super) decision_reason: Option<String>,
}
pub(super) type Book = BTreeMap<String, Request>;

pub(super) async fn request_book(
    ctx: &Governance<'_>,
    kind: &Kind,
    id: &str,
) -> Result<(Book, Condition)> {
    let (book, condition) = ctx.load::<Book>(&book_key(ctx, kind, id)).await?;
    Ok((book.unwrap_or_default(), condition))
}

/// Only accepted, still-current approvals may authorize a direct assignment.
/// A denied/rebound identity or retired list ends desire; stale inventory only
/// pauses grants and cannot itself authorize remote deletion.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::okta) struct Approval {
    pub version: u64,
    pub scope_version: u64,
    pub denial_generation: u64,
    pub expires_at: u64,
}
pub(super) struct Observation {
    pub approval: Option<Approval>,
    pub catalog_version: u64,
    pub policy_version: u64,
    pub fresh_until: u64,
    pub catalog_basis: Option<catalog::Basis>,
    pub retain_nested: bool,
    pub checks: Vec<Condition>,
}
pub(super) async fn observation(
    ctx: &Governance<'_>,
    kind: &Kind,
    id: &str,
    user: &str,
) -> Result<Observation> {
    let (catalog, c) = catalog::snapshot(ctx).await?;
    let (policy, p) = policy::snapshot(ctx).await?;
    let store = SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?;
    let (subject, s) = store
        .snapshot(
            ctx.target.cluster,
            ctx.target.tenant,
            ctx.target.integration_id,
            user,
        )
        .await?;
    let (book, b) = ctx.load::<Book>(&book_key(ctx, kind, id)).await?;
    let target = catalog
        .targets
        .iter()
        .find(|t| &t.kind == kind && t.id == id);
    let list = policy
        .lists
        .iter()
        .find(|l| &l.kind == kind && l.id == id && l.active);
    let approval = list
        .zip(subject.as_ref())
        .zip(book.as_ref().and_then(|b| b.get(user)))
        .and_then(|((l, s), r)| {
            (r.status == Status::Approved
                && s.disposition == SubjectDisposition::Active
                && r.requester == s.subject
                && r.denial_generation == s.denial_generation
                && r.scope_version == l.scope_version)
                .then_some(Approval {
                    version: r.version,
                    scope_version: l.scope_version,
                    denial_generation: r.denial_generation,
                    expires_at: r.expires_at.min(l.review_due),
                })
        });
    let time = now()?;
    let fresh_until = if target.is_some()
        && catalog.version != 0
        && policy.catalog_version == catalog.version
        && time >= catalog.observed_at
    {
        catalog.observed_at.saturating_add(301)
    } else {
        0
    };
    let mut checks=vec![c,p,s,b];
    let mut retain_nested=false;
    if let Some(subject) = subject.as_ref().filter(|s|s.disposition==SubjectDisposition::Active && policy.hierarchy.has_children(kind,id)) {
        // Missing or stale evidence is not authority to destroy a shared assignment.
        if fresh_until<=time {retain_nested=true;} else {
            let mut resolver=super::effective::Resolver::new(ctx,&policy,&catalog,time,subject);
            retain_nested=resolver.resolve(kind,id).await?.nested_until>time;
            checks.extend(resolver.into_conditions());
        }
    }
    Ok(Observation {
        approval,
        catalog_version: catalog.version,
        policy_version: policy.version,
        fresh_until,
        catalog_basis: target.and_then(|t| t.members.get(user)).cloned(),
        retain_nested,
        checks,
    })
}
fn denied() -> Error {
    Error::access_denied("governed access not available")
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::unavailable("clock unavailable"))?
        .as_secs())
}
fn reason_ok(reason: &str) -> bool {
    !reason.trim().is_empty() && reason.len() <= 1024 && !reason.chars().any(char::is_control)
}
pub(super) fn book_key(ctx: &Governance<'_>, kind: &Kind, id: &str) -> String {
    ctx.key(
        match kind {
            Kind::App => "app-requests",
            Kind::Group => "group-requests",
        },
        id,
    )
}
async fn subject(ctx: &Governance<'_>, user: &str) -> Result<(ExternalSubject, Condition)> {
    let store = SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?;
    let (s, c) = store
        .snapshot(
            ctx.target.cluster,
            ctx.target.tenant,
            ctx.target.integration_id,
            user,
        )
        .await?;
    Ok((
        s.filter(|s| s.disposition == SubjectDisposition::Active)
            .ok_or_else(denied)?,
        c,
    ))
}
pub(super) struct Scope {
    pub(super) catalog: catalog::Catalog,
    pub(super) policy: policy::Policy,
    pub(super) time: u64,
}
impl Scope {
    async fn read(ctx: &Governance<'_>) -> Result<(Self, Vec<Condition>)> {
        let (catalog, c) = catalog::snapshot(ctx).await?;
        let (policy, p) = policy::snapshot(ctx).await?;
        let time = now()?;
        if catalog.version == 0
            || policy.catalog_version != catalog.version
            || !matches!(time.checked_sub(catalog.observed_at), Some(0..=300))
        {
            return Err(denied());
        }
        Ok((
            Self {
                catalog,
                policy,
                time,
            },
            vec![c, p],
        ))
    }
    fn observed(&self, kind: &Kind, id: &str) -> Result<&Target> {
        let rows = &self.catalog.targets;
        let i = rows
            .binary_search_by(|t| (&t.kind, t.id.as_str()).cmp(&(kind, id)))
            .map_err(|_| denied())?;
        Ok(&rows[i])
    }
    fn target(&self, kind: &Kind, id: &str) -> Result<(&List, &Target)> {
        let rows = &self.policy.lists;
        let i = rows
            .binary_search_by(|l| (&l.kind, l.id.as_str()).cmp(&(kind, id)))
            .map_err(|_| denied())?;
        let list = &rows[i];
        if !list.active || list.review_due <= self.time {
            return Err(denied());
        }
        Ok((list, self.observed(kind, id)?))
    }
}

pub async fn portal(ctx: &Governance<'_>, cmd: PortalCommand) -> Result<Value> {
    let (_, mut checks) = ctx.session().await?;
    let user = match &cmd {
        PortalCommand::Discover { upstream_id }
        | PortalCommand::Request { upstream_id, .. }
        | PortalCommand::Launch { upstream_id, .. }
        | PortalCommand::Withdraw { upstream_id, .. } => upstream_id,
    };
    let (s, c) = subject(ctx, user).await?;
    if s.subject != ctx.actor() {
        return Err(denied());
    }
    let roles = ctx
        .authority
        .roles
        .authority(&ctx.authority.identity.roles)
        .await?;
    checks.extend(roles.checks);
    checks.add_conditions(vec![c]);
    let (scope, predicates) = Scope::read(ctx).await?;
    let eligible = |l: &List| l.requesters.iter().any(|r| roles.roles.contains_key(r));
    match cmd {
        PortalCommand::Discover { .. } => inventory::discover(ctx, &scope, &s, eligible, checks, predicates).await,
        PortalCommand::Launch { kind, id, .. } => inventory::launch(ctx, &scope, &s, &kind, &id, checks, predicates).await,
        PortalCommand::Request {
            kind,
            id,
            reason,
            expires_at,
            ..
        } => {
            let (list, target) = scope.target(&kind, &id)?;
            if !eligible(list) {
                return Err(denied());
            }
            if target.members.contains_key(&s.upstream_id) || scope.policy.hierarchy.has_children(&kind,&id) {
                let mut resolver=super::effective::Resolver::new(ctx,&scope.policy,&scope.catalog,scope.time,&s);
                if resolver.resolve(&kind,&id).await?.expires_at>scope.time{return Err(denied());}
                checks.add_conditions(resolver.into_conditions());
            }
            if !reason_ok(&reason)
                || expires_at <= scope.time
                || expires_at > scope.time + 180 * 86400
                || expires_at > list.review_due
            {
                return Err(Error::bad_parameter(
                    "reason and bounded future expiry required",
                ));
            }
            let key = book_key(ctx, &kind, &id);
            let (book, c) = ctx.load::<Book>(&key).await?;
            let mut book = book.unwrap_or_default();
            let prior = book.get(&s.upstream_id);
            if prior.is_some_and(|r| {
                r.expires_at > scope.time
                    && matches!(r.status, Status::Pending | Status::Approved)
                    && r.denial_generation == s.denial_generation
                    && r.scope_version == list.scope_version
            }) {
                return Err(Error::already_exists("request already open"));
            }
            if book.len() >= 2048 && prior.is_none() {
                return Err(Error::bad_parameter("managed list request limit reached"));
            }
            let version = prior
                .map_or(Some(1), |r| r.version.checked_add(1))
                .ok_or_else(|| Error::internal("request version exhausted"))?;
            book.insert(
                s.upstream_id.clone(),
                Request {
                    upstream_id: s.upstream_id,
                    requester: s.subject,
                    denial_generation: s.denial_generation,
                    version,
                    policy_version: scope.policy.version,
                    scope_version: list.scope_version,
                    reason,
                    expires_at,
                    status: Status::Pending,
                    reviewer: None,
                    decision_reason: None,
                },
            );
            checks.add_conditions(vec![c]);
            ctx.save(key, &book, checks, predicates, "okta.governance.requested")
                .await?;
            Ok(json!({"status":"pending","version":version}))
        }
        PortalCommand::Withdraw {
            kind,
            id,
            upstream_id,
            expected_version,
            reason,
        } => {
            if !reason_ok(&reason) {
                return Err(Error::bad_parameter("withdrawal reason required"));
            }
            let key = book_key(ctx, &kind, &id);
            let (book, c) = ctx.load::<Book>(&key).await?;
            let mut book = book.unwrap_or_default();
            let r = book.get_mut(&upstream_id).ok_or_else(denied)?;
            if r.requester != s.subject
                || r.denial_generation != s.denial_generation
                || r.version != expected_version
                || !matches!(r.status, Status::Pending | Status::Approved)
            {
                return Err(denied());
            }
            r.version = r.version.checked_add(1).ok_or_else(|| Error::internal("request version exhausted"))?;
            r.status = Status::Withdrawn;
            r.decision_reason = Some(reason);
            r.reviewer = Some(s.subject);
            checks.add_conditions(vec![c]);
            let result = json!({"status":r.status,"version":r.version});
            ctx.save(key, &book, checks, predicates, "okta.governance.withdrawn").await?;
            Ok(result)
        }
    }
}
pub async fn review(ctx: &Governance<'_>, cmd: ReviewCommand) -> Result<Value> {
    roster::handle(ctx, cmd).await
}

//! A provider observation proves delivery, not the provenance of a governed grant.
use super::{
    catalog::{Basis, Catalog, Kind, Target},
    hierarchy, membership,
    policy::Policy,
    review::{request_book, Request, Status},
    Governance,
};
use crate::okta::{
    assignment,
    identity::{ExternalSubject, SubjectDisposition, SubjectStore},
};
use pw_backend::Condition;
use pw_errs::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

// A single receipt must not require traversing an unbounded user × list product.
const MAX_EXPANSION_WORK: usize = 4 * hierarchy::MAX_NODES;
pub(super) struct Effective {
    pub expires_at: u64,
    pub basis_count: usize,
    pub direct_member: bool,
    pub nested_until: u64,
}
#[derive(Default)]
struct Node {
    request: Option<Request>,
    review_due: u64,
    direct_until: u64,
    inherited: bool,
}

pub(super) struct Resolver<'a> {
    ctx: &'a Governance<'a>,
    policy: &'a Policy,
    catalog: &'a Catalog,
    subject: &'a ExternalSubject,
    time: u64,
    nodes: BTreeMap<usize, Node>,
    conditions: Vec<Condition>,
}
fn lookup<'a>(catalog: &'a Catalog, kind: &Kind, id: &str) -> Option<&'a Target> {
    catalog
        .targets
        .binary_search_by(|t| (&t.kind, t.id.as_str()).cmp(&(kind, id)))
        .ok()
        .map(|i| &catalog.targets[i])
}
impl<'a> Resolver<'a> {
    pub fn new(
        ctx: &'a Governance<'a>,
        policy: &'a Policy,
        catalog: &'a Catalog,
        time: u64,
        subject: &'a ExternalSubject,
    ) -> Self {
        Self {
            ctx,
            policy,
            catalog,
            time,
            subject,
            nodes: BTreeMap::new(),
            conditions: Vec::new(),
        }
    }
    pub fn into_conditions(self) -> Vec<Condition> {
        self.conditions
    }
    fn index(&self, kind: &Kind, id: &str) -> Option<usize> {
        self.policy
            .lists
            .binary_search_by(|l| (&l.kind, l.id.as_str()).cmp(&(kind, id)))
            .ok()
    }
    pub fn record(&self, kind: &Kind, id: &str) -> Option<&Request> {
        self.nodes.get(&self.index(kind, id)?)?.request.as_ref()
    }
    async fn load(&mut self, i: usize) -> Result<()> {
        if self.nodes.contains_key(&i) {
            return Ok(());
        }
        let list = &self.policy.lists[i];
        let (mut book, bc) = request_book(self.ctx, &list.kind, &list.id).await?;
        let user = &self.subject.upstream_id;
        let request = book.remove(user);
        let (decisions, mc) = self
            .ctx
            .load::<membership::Book>(&membership::key(self.ctx, &list.kind, &list.id))
            .await?;
        self.conditions.extend([bc, mc]);
        let decision = decisions.as_ref().and_then(|b| b.get(user));
        let cert = decision.filter(|r| {
            r.status == membership::Status::Certified
                && r.subject.as_ref() == Some(&self.subject.subject)
                && r.denial_generation == Some(self.subject.denial_generation)
                && r.scope_version == list.scope_version
        });
        let review_due = cert
            .and_then(|r| r.certified_until)
            .unwrap_or(list.review_due);
        let mut direct_until = 0;
        let mut inherited = false;
        let suppress_import = decision.is_some() && cert.is_none();
        if let Some(r) = &request {
            if r.status == Status::Approved
                && r.requester == self.subject.subject
                && r.denial_generation == self.subject.denial_generation
                && r.scope_version == list.scope_version
            {
                direct_until = r.expires_at.min(review_due);
            }
        } else if !suppress_import {
            match lookup(self.catalog, &list.kind, &list.id).and_then(|t| t.members.get(user)) {
                Some(Basis::Direct) => {
                    if !is_mirror(self.policy, &list.kind, &list.id, user) {
                        let (edge, c) = self
                            .ctx
                            .load::<assignment::Edge>(&assignment::key(
                                self.ctx, &list.kind, &list.id, user,
                            ))
                            .await?;
                        self.conditions.push(c);
                        if !edge.is_some_and(|e| e.owns_direct_edge) {
                            direct_until = review_due;
                        }
                    }
                }
                Some(Basis::Inherited) => {
                    inherited = true;
                }
                None => {}
            }
        }
        self.nodes.insert(
            i,
            Node {
                request,
                review_due,
                direct_until,
                inherited,
            },
        );
        Ok(())
    }
    pub async fn resolve(&mut self, kind: &Kind, id: &str) -> Result<Effective> {
        let mut answer = Effective {
            expires_at: 0,
            basis_count: 0,
            direct_member: false,
            nested_until: 0,
        };
        let Some(root) = self.index(kind, id) else {
            return Ok(answer);
        };
        if self.subject.disposition != SubjectDisposition::Active {
            return Ok(answer);
        }
        // Widest path first: the first visit has the latest possible deadline to that source.
        // Count a shared source once, not once per path through a diamond.
        let mut heap = BinaryHeap::from([(u64::MAX, root)]);
        let mut seen = BTreeSet::new();
        while let Some((limit, i)) = heap.pop() {
            if !seen.insert(i) {
                continue;
            }
            if seen.len() > hierarchy::MAX_NODES {
                return Err(Error::bad_parameter("hierarchy expansion limit reached"));
            }
            let l = &self.policy.lists[i];
            if !l.active {
                continue;
            }
            self.load(i).await?;
            let n = &self.nodes[&i];
            let limit = limit.min(n.review_due);
            if limit <= self.time {
                continue;
            }
            let expiry = if i == root && n.inherited {
                limit
            } else {
                limit.min(n.direct_until)
            };
            if expiry > self.time {
                answer.expires_at = answer.expires_at.max(expiry);
                answer.basis_count += 1;
                if i == root {
                    answer.direct_member = !n.inherited;
                } else {
                    answer.nested_until = answer.nested_until.max(expiry);
                }
            }
            for child in children(self.policy, &l.kind, &l.id) {
                if let Some(j) = self.index(&child.kind, &child.id) {
                    if !seen.contains(&j) {
                        heap.push((limit, j));
                    }
                }
            }
        }
        Ok(answer)
    }
}

fn children<'a>(policy: &'a Policy, kind: &Kind, id: &str) -> &'a [hierarchy::Ref] {
    let edges = &policy.hierarchy.edges;
    edges
        .binary_search_by(|e| (&e.parent.kind, e.parent.id.as_str()).cmp(&(kind, id)))
        .map_or(&[], |i| edges[i].children.as_slice())
}

pub(super) fn is_mirror(policy: &Policy, kind: &Kind, id: &str, user: &str) -> bool {
    policy
        .hierarchy
        .mirrors
        .binary_search_by(|m| {
            (&m.target.kind, m.target.id.as_str(), m.user.as_str()).cmp(&(kind, id, user))
        })
        .is_ok()
}

/// A parent owner may see effective members of that parent, not the child
/// lists, their owners, or the individual approval records behind the result.
pub(super) async fn roster_access(
    ctx: &Governance<'_>,
    policy: &Policy,
    catalog: &Catalog,
    time: u64,
    kind: &Kind,
    id: &str,
    mut users: BTreeSet<String>,
) -> Result<(
    BTreeMap<String, (Option<ExternalSubject>, Option<Effective>)>,
    Vec<Condition>,
)> {
    let mut stack: Vec<_> = children(policy, kind, id).iter().collect();
    let mut seen = BTreeSet::new();
    let mut fences = Vec::new();
    while let Some(node) = stack.pop() {
        if !seen.insert(node) {
            continue;
        }
        if seen.len() > hierarchy::MAX_NODES {
            return Err(Error::bad_parameter("hierarchy expansion limit reached"));
        }
        if let Some(target) = lookup(catalog, &node.kind, &node.id) {
            users.extend(target.members.keys().cloned());
        }
        let (requests, c) = request_book(ctx, &node.kind, &node.id).await?;
        fences.push(c);
        users.extend(
            requests
                .into_iter()
                .filter(|(_, r)| r.status == Status::Approved && r.expires_at > time)
                .map(|(u, _)| u),
        );
        if users.len() > hierarchy::MAX_NODES {
            return Err(Error::bad_parameter(
                "effective roster exceeds member limit",
            ));
        }
        stack.extend(children(policy, &node.kind, &node.id));
    }
    let mut members = BTreeMap::new();
    if users.len().saturating_mul(seen.len() + 1) > MAX_EXPANSION_WORK {
        return Err(Error::bad_parameter(
            "effective roster exceeds expansion budget",
        ));
    }
    if !users.is_empty() {
        let store = SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?;
        for user in users {
            let (s, c) = store
                .snapshot(
                    ctx.target.cluster,
                    ctx.target.tenant,
                    ctx.target.integration_id,
                    &user,
                )
                .await?;
            fences.push(c);
            let access = if let Some(subject) = s
                .as_ref()
                .filter(|s| s.disposition == SubjectDisposition::Active)
            {
                let mut resolver = Resolver::new(ctx, policy, catalog, time, subject);
                let e = resolver.resolve(kind, id).await?;
                fences.extend(resolver.into_conditions());
                Some(e)
            } else {
                None
            };
            members.insert(user, (s, access));
        }
    }
    Ok((members, fences))
}

/// Capture provenance on the same CAS as the first direct observation. Do not
/// relabel a direct grant already observed before nesting. Keep the tombstone
/// until a complete catalog actually observes that assignment absent.
pub(super) async fn refresh_mirrors(
    ctx: &Governance<'_>,
    policy: &mut Policy,
    old: &Catalog,
    new: &Catalog,
    fences: &mut Vec<Condition>,
) -> Result<()> {
    policy.hierarchy.mirrors.retain(|m| {
        lookup(new, &m.target.kind, &m.target.id).and_then(|t| t.members.get(&m.user))
            == Some(&Basis::Direct)
    });
    if policy.hierarchy.edges.is_empty() {
        return Ok(());
    }
    let store = SubjectStore::new(ctx.backend.clone(), ctx.audit.clone())?;
    let mut additions = Vec::new();
    for edge in &policy.hierarchy.edges {
        let p = &edge.parent;
        let Some(target) = lookup(new, &p.kind, &p.id) else {
            continue;
        };
        let prior = lookup(old, &p.kind, &p.id);
        for (user, basis) in &target.members {
            if *basis != Basis::Direct
                || prior.and_then(|t| t.members.get(user)) == Some(&Basis::Direct)
            {
                continue;
            }
            let (subject, c) = store
                .snapshot(
                    ctx.target.cluster,
                    ctx.target.tenant,
                    ctx.target.integration_id,
                    user,
                )
                .await?;
            fences.push(c);
            if fences.len() > MAX_EXPANSION_WORK {
                return Err(Error::bad_parameter(
                    "mirror projection exceeds expansion budget",
                ));
            }
            let Some(subject) = subject else { continue };
            let mut resolver = Resolver::new(ctx, policy, new, new.observed_at, &subject);
            let result = resolver.resolve(&p.kind, &p.id).await?;
            fences.extend(resolver.into_conditions());
            if result.nested_until > new.observed_at {
                additions.push(hierarchy::Mirror {
                    target: p.clone(),
                    user: user.clone(),
                });
            }
        }
    }
    if !additions.is_empty() {
        policy.hierarchy.mirrors.extend(additions);
        policy.hierarchy.mirrors.sort_unstable();
        policy.hierarchy.mirrors.dedup();
    }
    Ok(())
}

use super::{
    catalog,
    policy::{List, Policy, PolicyCommand},
    Governance,
};
use pw_backend::{authority::AdmissionChecks, Condition};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const MAX_NODES: usize = 4096;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ref {
    pub kind: catalog::Kind,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    pub parent: Ref,
    #[serde(default)]
    pub children: Vec<Ref>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub struct Graph {
    #[serde(default)]
    pub edges: Vec<Edge>,
    #[serde(default)]
    pub mirrors: Vec<Mirror>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Mirror {
    pub target: Ref,
    pub user: String,
}
impl Graph {
    pub fn has_children(&self, kind: &catalog::Kind, id: &str) -> bool {
        self.edges
            .binary_search_by(|e| (&e.parent.kind, e.parent.id.as_str()).cmp(&(kind, id)))
            .is_ok()
    }
}

fn active<'a>(lists: &'a [List], node: &Ref) -> Option<&'a List> {
    let i = lists
        .binary_search_by(|l| (&l.kind, &l.id).cmp(&(&node.kind, &node.id)))
        .ok()?;
    lists.get(i).filter(|l| l.active)
}

fn validate(graph: &Graph, lists: &[List]) -> Result<()> {
    // Kahn's algorithm computes the longest path even when two branches merge.
    let mut incoming = BTreeMap::new();
    let mut adjacency = BTreeMap::new();
    let mut edges = 0;
    for edge in &graph.edges {
        if active(lists, &edge.parent).is_none()
            || adjacency.insert(&edge.parent, &edge.children).is_some()
            || edge.children.is_empty()
        {
            return Err(Error::bad_parameter("invalid hierarchy parent"));
        }
        incoming.entry(&edge.parent).or_insert((0usize, 1usize));
        for child in &edge.children {
            if active(lists, child).is_none() {
                return Err(Error::bad_parameter("inactive hierarchy child"));
            }
            incoming.entry(child).or_insert((0, 1)).0 += 1;
            edges += 1;
            if edges > MAX_NODES || incoming.len() > MAX_NODES {
                return Err(Error::bad_parameter("hierarchy graph limit reached"));
            }
        }
    }
    let mut ready: Vec<_> = incoming
        .iter()
        .filter_map(|(&node, &(degree, _))| (degree == 0).then_some(node))
        .collect();
    let mut processed = 0;
    while let Some(node) = ready.pop() {
        processed += 1;
        let depth = incoming[node].1;
        if depth > MAX_DEPTH {
            return Err(Error::bad_parameter("hierarchy depth limit reached"));
        }
        if let Some(children) = adjacency.get(node) {
            for child in children.iter() {
                let (degree, d) = incoming
                    .get_mut(child)
                    .ok_or_else(|| Error::internal("missing hierarchy node"))?;
                *d = (*d).max(depth + 1);
                *degree -= 1;
                if *degree == 0 {
                    ready.push(child);
                }
            }
        }
    }
    if processed != incoming.len() {
        return Err(Error::bad_parameter("hierarchy cycle"));
    }
    Ok(())
}
pub(super) fn retain(graph: &mut Graph, valid: impl Fn(&Ref) -> bool) {
    graph.edges.retain_mut(|e| {
        if !valid(&e.parent) {
            return false;
        }
        e.children.retain(&valid);
        !e.children.is_empty()
    });
}
pub(super) fn prune(graph: &mut Graph, old: &[List], new: &[List]) {
    retain(graph, |r| {
        active(old, r)
            .zip(active(new, r))
            .is_some_and(|(a, b)| a.scope_version == b.scope_version)
    });
}

pub(super) fn rows(graph: &Graph) -> Value {
    graph
        .edges
        .iter()
        .map(|e| json!({"kind":e.parent.kind,"id":e.parent.id,"children":e.children}))
        .collect()
}
pub(super) fn view(version: u64, graph: &Graph) -> Value {
    json!({"version":version,"hierarchy":rows(graph)})
}

/// Count references that make a list part of a live hierarchy. The graph is
/// scoped to one enrollment, so detaching these edges never changes another
/// enrollment's lists.
pub(super) fn reference_counts(graph: &Graph) -> (usize, usize) {
    let nested = graph.edges.iter().map(|edge| edge.children.len()).sum();
    let referenced = graph.edges.len() + nested;
    (referenced, nested)
}

/// Remove hierarchy references while retaining every projected list and mirror
/// observation. Mirrors are bookkeeping, not an independent teardown guard.
pub(super) fn detach_all(graph: &mut Graph) {
    graph.edges.clear();
}

pub(crate) async fn references(
    ctx: &Governance<'_>,
) -> Result<(usize, usize, u64, Condition)> {
    let (policy, fence) = super::policy::snapshot(ctx).await?;
    let (referenced, nested) = reference_counts(&policy.hierarchy);
    Ok((referenced, nested, policy.version, fence))
}

pub(crate) async fn detach(
    ctx: &Governance<'_>,
    checks: AdmissionChecks,
    expected_version: u64,
) -> Result<()> {
    let (mut policy, fence) = super::policy::snapshot(ctx).await?;
    if policy.version != expected_version {
        return Err(Error::already_exists("policy version changed"));
    }
    let (referenced, _) = reference_counts(&policy.hierarchy);
    if referenced == 0 {
        return Ok(());
    }
    detach_all(&mut policy.hierarchy);
    policy.version = policy
        .version
        .checked_add(1)
        .ok_or_else(|| Error::internal("policy version exhausted"))?;
    ctx.save(
        ctx.key("policy", "current"),
        &policy,
        checks,
        vec![fence],
        "okta.lifecycle.references_resolved",
    )
    .await
}

pub(super) async fn edit(
    ctx: &Governance<'_>,
    cmd: PolicyCommand,
    mut current: Policy,
    checks: AdmissionChecks,
    conditions: Vec<Condition>,
) -> Result<Value> {
    let PolicyCommand::SetChildren {
        kind,
        id,
        mut children,
        expected_version,
    } = cmd
    else {
        return Err(Error::internal("not a hierarchy edit"));
    };
    if current.version != expected_version {
        return Err(Error::already_exists("policy version changed"));
    }
    let parent = Ref { kind, id };
    if active(&current.lists, &parent).is_none() {
        return Err(Error::bad_parameter("inactive hierarchy parent"));
    }
    if children.len() > MAX_NODES {
        return Err(Error::bad_parameter("too many hierarchy children"));
    }
    children.sort_unstable();
    if children.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::bad_parameter("duplicate hierarchy child"));
    }
    let edges = &mut current.hierarchy.edges;
    match edges.binary_search_by(|e| e.parent.cmp(&parent)) {
        Ok(i) if children.is_empty() => {
            edges.remove(i);
        }
        Ok(i) => edges[i].children = children,
        Err(i) if !children.is_empty() => edges.insert(i, Edge { parent, children }),
        Err(_) => {}
    }
    validate(&current.hierarchy, &current.lists)?;
    current.version = current
        .version
        .checked_add(1)
        .ok_or_else(|| Error::internal("policy version exhausted"))?;
    ctx.save(
        ctx.key("policy", "current"),
        &current,
        checks,
        conditions,
        "okta.policy.hierarchy",
    )
    .await?;
    Ok(view(current.version, &current.hierarchy))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(ids: &[&str]) -> (Policy, catalog::Catalog) {
        let lists = ids
            .iter()
            .map(|id| crate::okta::governance::policy::List {
                kind: catalog::Kind::Group,
                id: (*id).into(),
                name: (*id).into(),
                owners: Vec::new(),
                requesters: Vec::new(),
                active: true,
                scope_version: 1,
                review_due: u64::MAX,
                label: String::new(),
                member_count: 0,
                direct_count: 0,
                inherited_count: 0,
                retired_reason: None,
            })
            .collect();
        let targets = ids
            .iter()
            .map(|id| pw_okta_client::catalog::Target {
                kind: catalog::Kind::Group,
                id: (*id).into(),
                name: (*id).into(),
                members: BTreeMap::new(),
                launch_url: None,
            })
            .collect();
        (
            Policy {
                version: 1,
                catalog_version: 1,
                rules: Vec::new(),
                lists,
                hierarchy: Graph::default(),
            },
            catalog::Catalog {
                version: 1,
                observed_at: 1,
                targets,
            },
        )
    }

    #[test]
    fn a05_rejects_cycle() {
        let (policy, _) = scope(&["a", "b"]);
        let graph = Graph {
            edges: vec![
                Edge {
                    parent: Ref {
                        kind: catalog::Kind::Group,
                        id: "a".into(),
                    },
                    children: vec![Ref {
                        kind: catalog::Kind::Group,
                        id: "b".into(),
                    }],
                },
                Edge {
                    parent: Ref {
                        kind: catalog::Kind::Group,
                        id: "b".into(),
                    },
                    children: vec![Ref {
                        kind: catalog::Kind::Group,
                        id: "a".into(),
                    }],
                },
            ],
            mirrors: Vec::new(),
        };
        assert!(validate(&graph, &policy.lists).is_err());
    }

    #[test]
    fn a05_accepts_bounded_diamond() {
        let (policy, _) = scope(&["a", "b", "c", "d"]);
        let r = |id: &str| Ref {
            kind: catalog::Kind::Group,
            id: id.into(),
        };
        let graph = Graph {
            edges: vec![
                Edge {
                    parent: r("a"),
                    children: vec![r("b"), r("c")],
                },
                Edge {
                    parent: r("b"),
                    children: vec![r("d")],
                },
                Edge {
                    parent: r("c"),
                    children: vec![r("d")],
                },
            ],
            mirrors: Vec::new(),
        };
        assert!(validate(&graph, &policy.lists).is_ok());
    }
    #[test]
    fn a05_rejects_depth_and_expansion_overflow() {
        let ids: Vec<_> = (0..=MAX_NODES).map(|n| format!("n{n:05}")).collect();
        let (policy, _) = scope(&ids.iter().map(String::as_str).collect::<Vec<_>>());
        let node = |i: usize| Ref {
            kind: catalog::Kind::Group,
            id: ids[i].clone(),
        };
        let mut graph = Graph {
            edges: (0..MAX_DEPTH - 1)
                .map(|i| Edge {
                    parent: node(i),
                    children: vec![node(i + 1)],
                })
                .collect(),
            ..Graph::default()
        };
        assert!(validate(&graph, &policy.lists).is_ok());
        graph.edges.push(Edge {
            parent: node(MAX_DEPTH - 1),
            children: vec![node(MAX_DEPTH)],
        });
        assert!(validate(&graph, &policy.lists).is_err());
        graph.edges = vec![Edge {
            parent: node(0),
            children: (1..=MAX_NODES).map(node).collect(),
        }];
        assert!(validate(&graph, &policy.lists).is_err());
    }
}

use super::{catalog, hierarchy, Governance};
use crate::okta::Privilege;
use jiff::{tz::TimeZone, ToSpan, Timestamp};
use pw_backend::Condition;
use pw_errs::{Error, Result};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub use catalog::Kind;

mod editor;
mod selectivity;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Matcher {
    Id { value: String },
    Name { value: String },
    Glob { value: String },
    Regex { value: String },
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub priority: u32,
    /// None selects matching targets of either kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    pub matcher: Matcher,
    pub label: String,
    #[serde(default)]
    pub owners: Vec<String>,
    #[serde(default)]
    pub requesters: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct List {
    pub kind: Kind,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub owners: Vec<String>,
    #[serde(default)]
    pub requesters: Vec<String>,
    pub active: bool,
    /// Changes on owner policy edits or re-entry into scope, not on provider renames or reads.
    pub scope_version: u64,
    pub review_due: u64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub member_count: u64,
    #[serde(default)]
    pub direct_count: u64,
    #[serde(default)]
    pub inherited_count: u64,
    #[serde(default)]
    pub retired_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub version: u64,
    pub catalog_version: u64,
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub lists: Vec<List>,
    #[serde(default)]
    pub hierarchy: hierarchy::Graph,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyCommand {
    Read,
    Hierarchy,
    SetChildren {
        kind: Kind,
        id: String,
        children: Vec<hierarchy::Ref>,
        expected_version: u64,
    },
    CreateRule {
        rule: Rule,
        expected_version: u64,
        catalog_version: u64,
        #[serde(default)]
        dry_run: bool,
    },
    UpdateRule {
        priority: u32,
        rule: Rule,
        expected_version: u64,
        catalog_version: u64,
        #[serde(default)]
        dry_run: bool,
    },
    DeleteRule {
        priority: u32,
        expected_version: u64,
        catalog_version: u64,
        #[serde(default)]
        dry_run: bool,
    },
    Preview {
        rules: Vec<Rule>,
        catalog_version: u64,
    },
    Apply {
        rules: Vec<Rule>,
        expected_version: u64,
        catalog_version: u64,
    },
    Import {
        rules: Vec<Rule>,
        expected_version: u64,
        catalog_version: u64,
    },
    Owners {
        kind: Kind,
        id: String,
        owners: Vec<String>,
        requesters: Vec<String>,
        expected_version: u64,
    },
}

pub(super) async fn snapshot(ctx: &Governance<'_>) -> Result<(Policy, Condition)> {
    let (policy, condition) = ctx.load::<Policy>(&ctx.key("policy", "current")).await?;
    Ok((policy.unwrap_or_else(empty), condition))
}

/// A reader may reapply a committed rule, never change it. Publish the
/// resulting list projection with the catalog so launch cannot mix observations.
pub(super) fn refresh_projection(policy: &mut Policy, catalog: &catalog::Catalog) -> Result<()> {
    let version = next_version(policy.version)?;
    let lists = materialize(&policy.lists, &policy.rules, &catalog.targets, version)?;
    if lists != policy.lists {
        hierarchy::prune(&mut policy.hierarchy,&policy.lists,&lists);
        policy.version = version;
        policy.lists = lists;
    }
    policy.catalog_version = catalog.version;
    Ok(())
}

/// A projected member grant identifies one target in one enrollment generation.
/// It is never an editable RBAC role or a source for an outbound assignment.
pub(super) fn grant_id(ctx: &Governance<'_>, kind: &Kind, id: &str) -> Result<String> {
    let key = ctx.physical(ctx.key(
        match kind {
            Kind::App => "app-members",
            Kind::Group => "group-members",
        },
        id,
    ))?;
    Ok(format!(
        "okta-member:{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, key.as_bytes()).as_ref())
    ))
}

fn view(ctx: &Governance<'_>, policy: &Policy) -> Result<Value> {
    let mut result = serde_json::json!({"version":policy.version,"catalog_version":policy.catalog_version,"rules":policy.rules,"lists":policy.lists,"hierarchy":hierarchy::rows(&policy.hierarchy)});
    for (row, list) in result["lists"]
        .as_array_mut()
        .ok_or_else(|| Error::internal("encode lists"))?
        .iter_mut()
        .zip(&policy.lists)
    {
        row["member_grant"] = grant_id(ctx, &list.kind, &list.id)?.into();
    }
    Ok(result)
}

pub async fn command(ctx: &Governance<'_>, cmd: PolicyCommand) -> Result<Value> {
    let (_, checks) = ctx.admit(Privilege::ManageRules).await?;
    let (catalog, catalog_condition) = catalog::snapshot(ctx).await?;
    let key = ctx.key("policy", "current");
    let (stored, policy_condition) = ctx.load::<Policy>(&key).await?;
    let current = stored.unwrap_or_else(empty);
    match cmd {
        PolicyCommand::Read => {
            ctx.verify(checks, vec![catalog_condition, policy_condition])
                .await?;
            let mut view = view(ctx, &current)?;
            view["observed_catalog_version"] = catalog.version.into();
            Ok(view)
        }
        PolicyCommand::Hierarchy => {
            ctx.verify(checks, vec![catalog_condition, policy_condition]).await?;
            Ok(hierarchy::view(current.version, &current.hierarchy))
        }
        cmd @ PolicyCommand::SetChildren { .. } => {
            hierarchy::edit(ctx,cmd,current,checks,vec![catalog_condition,policy_condition]).await
        }
        PolicyCommand::Owners {
            kind,
            id,
            owners,
            requesters,
            expected_version,
        } => {
            check_version(expected_version, current.version)?;
            validate_people(&owners, &requesters)?;
            let mut next = current;
            let item = next
                .lists
                .iter_mut()
                .find(|x| x.kind == kind && x.id == id)
                .ok_or_else(|| Error::not_found("governed list"))?;
            item.owners = owners;
            item.requesters = requesters;
            next.version = next_version(next.version)?;
            item.scope_version = next.version;
            hierarchy::retain(&mut next.hierarchy,|r|r.kind!=kind||r.id!=id);
            ctx.save(
                key,
                &next,
                checks,
                vec![catalog_condition, policy_condition],
                "okta.policy.owners",
            )
            .await?;
            view(ctx, &next)
        }
        cmd => {
            editor::change(
                ctx,
                cmd,
                current,
                &catalog,
                checks,
                vec![catalog_condition, policy_condition],
            )
            .await
        }
    }
}

fn empty() -> Policy {
    Policy {
        version: 0,
        catalog_version: 0,
        rules: Vec::new(),
        lists: Vec::new(),
        hierarchy: hierarchy::Graph::default(),
    }
}
fn check_version(expected: u64, current: u64) -> Result<()> {
    if expected != current {
        Err(Error::already_exists("policy version changed"))
    } else {
        Ok(())
    }
}
fn check_catalog(expected: u64, actual: u64) -> Result<()> {
    if expected != actual {
        Err(Error::already_exists("catalog version changed"))
    } else {
        Ok(())
    }
}
fn next_version(version: u64) -> Result<u64> {
    version
        .checked_add(1)
        .ok_or_else(|| Error::bad_parameter("policy version exhausted"))
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}
fn validate_names(names: &[String]) -> Result<()> {
    if names.len() > 128
        || names.iter().any(|s| !valid_text(s))
        || names.iter().collect::<BTreeSet<_>>().len() != names.len()
    {
        return Err(Error::bad_parameter("invalid or duplicate owner/requester"));
    }
    Ok(())
}
fn validate_people(owners: &[String], requesters: &[String]) -> Result<()> {
    if owners.is_empty() {
        return Err(Error::bad_parameter("at least one owner is required"));
    }
    validate_names(owners)?;
    validate_names(requesters)
}

enum Compiled<'a> {
    All,
    Id(&'a str),
    Name(&'a str),
    Pattern(regex::Regex),
}
impl<'a> Compiled<'a> {
    fn new(m: &'a Matcher) -> Result<Self> {
        let pattern = match m {
            Matcher::All => return Ok(Self::All),
            Matcher::Id { value } if valid_text(value) => return Ok(Self::Id(value)),
            Matcher::Name { value } if valid_text(value) => return Ok(Self::Name(value)),
            Matcher::Glob { value }
                if valid_text(value) && value.chars().any(|c| !matches!(c, '*' | '?')) =>
            {
                regex::escape(value)
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".")
            }
            Matcher::Regex { value }
                if valid_text(value) && value.starts_with('^') && value.ends_with('$') =>
            {
                value.clone()
            }
            _ => {
                return Err(Error::bad_parameter(
                    "invalid matcher; use all for unfiltered discovery",
                ))
            }
        };
        let pattern = format!(r"\A(?:{pattern})\z");
        let re = RegexBuilder::new(&pattern)
            .size_limit(128 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .map_err(|_| Error::bad_parameter("invalid or oversized pattern"))?;
        if re.is_match("") {
            return Err(Error::bad_parameter(
                "matcher must not accept an empty name",
            ));
        }
        if matches!(m, Matcher::Regex { .. }) {
            selectivity::require_selective(&pattern, &re)?;
        }
        Ok(Self::Pattern(re))
    }
    fn matches(&self, t: &catalog::Target) -> bool {
        match self {
            Self::All => true,
            Self::Id(id) => id == &t.id,
            Self::Name(name) => name == &t.name,
            Self::Pattern(re) => re.is_match(&t.id) || re.is_match(&t.name),
        }
    }
}

fn kind_order(k: &Kind) -> u8 {
    match k {
        Kind::App => 0,
        Kind::Group => 1,
    }
}
fn materialize(
    old: &[List],
    rules: &[Rule],
    targets: &[catalog::Target],
    version: u64,
) -> Result<Vec<List>> {
    if rules.len() > 128 {
        return Err(Error::bad_parameter("too many import rules"));
    }
    let mut sorted = BTreeMap::new();
    for rule in rules {
        validate_names(&rule.owners)?;
        validate_names(&rule.requesters)?;
        if !valid_text(&rule.label)
            || sorted
                .insert(rule.priority, (Compiled::new(&rule.matcher)?, rule))
                .is_some()
        {
            return Err(Error::bad_parameter(
                "invalid label or duplicate rule priority",
            ));
        }
    }
    let due = Timestamp::now()
        .to_zoned(TimeZone::UTC)
        .checked_add(6.months())
        .map_err(|_| Error::internal("review deadline overflow"))?
        .timestamp()
        .as_second()
        .try_into()
        .map_err(|_| Error::internal("review deadline before epoch"))?;
    let mut previous: BTreeMap<_, _> = old
        .iter()
        .map(|l| ((kind_order(&l.kind), l.id.as_str()), l))
        .collect();
    let mut lists = Vec::new();
    for t in targets {
        let direct = t
            .members
            .values()
            .filter(|basis| matches!(basis, catalog::Basis::Direct))
            .count();
        let prior = previous.remove(&(kind_order(&t.kind), t.id.as_str()));
        let selected = sorted
            .values()
            .rev()
            .find(|(m, r)| r.kind.as_ref().is_none_or(|k| k == &t.kind) && m.matches(t));
        let Some((_, rule)) = selected.filter(|_| direct != 0) else {
            if let Some(prior) = prior {
                let mut retired = prior.clone();
                retired.active = false;
                retired.name.clone_from(&t.name);
                retired.member_count = t.members.len() as u64;
                retired.direct_count = direct as u64;
                retired.inherited_count = retired.member_count - retired.direct_count;
                retired.retired_reason = Some(
                    if direct == 0 {
                        "no direct members"
                    } else {
                        "no longer selected"
                    }
                    .into(),
                );
                lists.push(retired);
            }
            continue;
        };
        if prior.is_none() && rule.owners.is_empty() {
            continue;
        }
        let (owners, requesters, review_due) = prior
            .map_or((&rule.owners, &rule.requesters, due), |l| {
                (&l.owners, &l.requesters, l.review_due)
            });
        lists.push(List {
            kind: t.kind.clone(),
            id: t.id.clone(),
            name: t.name.clone(),
            owners: owners.clone(),
            requesters: requesters.clone(),
            active: true,
            scope_version: prior
                .filter(|l| l.active && l.label == rule.label)
                .map_or(version, |l| l.scope_version),
            review_due,
            label: rule.label.clone(),
            member_count: t.members.len() as u64,
            direct_count: direct as u64,
            inherited_count: (t.members.len() - direct) as u64,
            retired_reason: None,
        });
    }
    for prior in previous.into_values() {
        let mut retired = prior.clone();
        retired.active = false;
        retired.retired_reason = Some("absent from complete catalog".into());
        retired.member_count = 0;
        retired.direct_count = 0;
        retired.inherited_count = 0;
        lists.push(retired);
    }
    lists.sort_by(|a, b| (kind_order(&a.kind), &a.id).cmp(&(kind_order(&b.kind), &b.id)));
    Ok(lists)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a05_patterns_are_anchored_and_bounded() -> pw_test_support::TestResult {
        let re = |s: &str| Matcher::Regex { value: s.into() };
        assert!(Compiled::new(&re("^[broken$")).is_err());
        assert!(Compiled::new(&re("^.*$")).is_err());
        assert!(Compiled::new(&re("^(?:[\\s\\S]+)$")).is_err());
        assert!(Compiled::new(&re("^[a-zA-Z0-9_-]+$")).is_err());
        assert!(Compiled::new(&re("^.{1,3}$")).is_ok());
        let selector = re("^Prod[0-9]+|Stage$");
        let Compiled::Pattern(m) = Compiled::new(&selector)? else {
            return Err("missing regex".into());
        };
        assert!(m.is_match("Prod23") && m.is_match("Stage"));
        assert!(!m.is_match("Prod23-extra") && !m.is_match("PreStage"));
        Ok(())
    }
}

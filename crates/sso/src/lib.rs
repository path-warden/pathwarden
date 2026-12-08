//! SSO connector role mapping (design.md §3.9; Requirement 16.3-4).
//!
//! After an OIDC ID token is verified, approved claims are populated into identity traits.
//! [`map_roles`] evaluates explicit connector rules and unions the matched roles. An empty result
//! means login is denied; external group names are never treated as local roles.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod diagnostic;
pub mod directory;
pub mod oidc;
pub mod registry;
pub mod resource;
pub mod saml_document;

use pw_identity::Traits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One `claims_to_roles` rule.
#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

/// Bounded ordered policy applied after provider verification.
#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct MappingPolicy {
    #[serde(default)]
    pub rules: Vec<ClaimMapping>,
    /// Concrete role names approved by the live role catalog.
    #[serde(default)]
    pub approved_roles: Vec<String>,
    #[serde(default)]
    pub transforms: Vec<TraitTransform>,
}

#[derive(schemars::JsonSchema)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TraitTransform {
    pub claim: String,
    #[serde(default)]
    pub add: Vec<String>,
    #[serde(default)]
    pub drop: bool,
    #[serde(default)]
    pub normalize: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingEvaluation {
    pub roles: Vec<String>,
    pub traits: Traits,
    pub explanation: crate::transaction::MappingExplanation,
}

const MAX_RULES: usize = 128;
const MAX_CAPTURE: usize = 256;
const MAX_TRAIT_KEYS: usize = 64;
const MAX_TRAIT_VALUES: usize = 32;

/// Evaluate one deterministic policy. `allowed_roles` is the live role catalog;
/// configured approved roles are an additional allowlist, never a replacement.
pub fn evaluate_mapping(
    policy: &MappingPolicy,
    input: &Traits,
    allowed_roles: &BTreeSet<String>,
) -> std::result::Result<MappingEvaluation, crate::transaction::MappingOutcome> {
    let live_roles = allowed_roles;
    if policy.rules.len() > MAX_RULES
        || policy.approved_roles.len() > 256
        || policy.transforms.len() > MAX_TRAIT_KEYS
        || policy.transforms.iter().any(|transform| {
            transform.add.len() > MAX_TRAIT_VALUES
                || transform.claim.len() > MAX_CAPTURE
                || transform.add.iter().any(|value| value.len() > MAX_CAPTURE)
        })
    {
        return Err(crate::transaction::MappingOutcome::Rejected);
    }
    if input.len() > MAX_TRAIT_KEYS
        || input.values().any(|values| {
            values.len() > MAX_TRAIT_VALUES || values.iter().any(|value| value.len() > MAX_CAPTURE)
        })
    {
        return Err(crate::transaction::MappingOutcome::Rejected);
    }
    let approved = &policy.approved_roles;
    let mut traits = input.clone();
    let mut roles = BTreeSet::new();
    let mut matched = Vec::new();
    for (index, rule) in policy.rules.iter().enumerate() {
        let Some(values) = input.get(&rule.claim) else {
            continue;
        };
        let mut rule_matched = false;
        for value in values {
            let Some(capture) = match_rule(&rule.value, value) else {
                continue;
            };
            rule_matched = true;
            for target in &rule.roles {
                let role = substitute(target, capture)?;
                if role.len() > MAX_CAPTURE || role.contains('{') || role.contains('}') {
                    return Err(crate::transaction::MappingOutcome::Rejected);
                }
                if !approved.is_empty() && !approved.iter().any(|approved| approved == &role) {
                    return Err(crate::transaction::MappingOutcome::ForbiddenTarget);
                }
                if !live_roles.contains(&role) {
                    return Err(if approved.is_empty() {
                        crate::transaction::MappingOutcome::ForbiddenTarget
                    } else {
                        crate::transaction::MappingOutcome::StaleTarget
                    });
                }
                roles.insert(role);
            }
        }
        if rule_matched {
            matched.push(format!("r{index}"));
        }
    }
    for transform in &policy.transforms {
        if crate::resource::is_protected_trait_key(&transform.claim) {
            return Err(crate::transaction::MappingOutcome::ForbiddenTarget);
        }
        if transform.drop {
            traits.remove(&transform.claim);
            continue;
        }
        let values = if transform.add.is_empty() {
            traits
                .get_mut(&transform.claim)
                .filter(|v| !v.is_empty())
                .ok_or(crate::transaction::MappingOutcome::MissingReleasedTrait)?
        } else {
            traits.entry(transform.claim.clone()).or_default()
        };
        if transform.normalize {
            for value in values.iter_mut() {
                *value = value.trim().to_ascii_lowercase();
                if value.len() > MAX_CAPTURE {
                    return Err(crate::transaction::MappingOutcome::Rejected);
                }
            }
        }
        for value in &transform.add {
            if values.len() >= MAX_TRAIT_VALUES || value.len() > MAX_CAPTURE {
                return Err(crate::transaction::MappingOutcome::Rejected);
            }
            values.push(value.clone());
        }
    }
    if roles.is_empty() {
        return Err(
            if policy
                .rules
                .iter()
                .any(|rule| !input.contains_key(&rule.claim))
            {
                crate::transaction::MappingOutcome::MissingInput
            } else {
                crate::transaction::MappingOutcome::NoMatch
            },
        );
    }
    let released = policy
        .transforms
        .iter()
        .filter(|transform| !transform.drop)
        .map(|transform| transform.claim.as_str())
        .collect::<BTreeSet<_>>();
    traits.retain(|claim, _| released.contains(claim.as_str()));
    Ok(MappingEvaluation {
        roles: roles.into_iter().collect(),
        traits,
        explanation: crate::transaction::MappingExplanation {
            outcome: crate::transaction::MappingOutcome::Matched,
            matched_rule_ids: matched,
            released_traits: released.into_iter().map(str::to_string).collect(),
        },
    })
}

fn legacy_match<'a>(pattern: &str, value: &'a str) -> Option<Option<&'a str>> {
    if pattern == "*" {
        return (!value.is_empty()).then_some(None);
    }
    (value == pattern).then_some(None)
}

fn match_rule<'a>(pattern: &str, value: &'a str) -> Option<Option<&'a str>> {
    if pattern == "*" {
        return (!value.is_empty()).then_some(None);
    }
    let marker = "{capture}";
    let Some((prefix, suffix)) = pattern.split_once(marker) else {
        return (value == pattern).then_some(None);
    };
    if suffix.contains(marker) || prefix.is_empty() && suffix.is_empty() {
        return None;
    }
    let capture = value.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (!capture.is_empty() && capture.len() <= MAX_CAPTURE).then_some(Some(capture))
}

fn substitute(
    value: &str,
    capture: Option<&str>,
) -> Result<String, crate::transaction::MappingOutcome> {
    if !value.contains("$1") {
        return Ok(value.to_string());
    }
    let capture = capture.ok_or(crate::transaction::MappingOutcome::Rejected)?;
    let result = value.replace("$1", capture);
    (result.len() <= MAX_CAPTURE)
        .then_some(result)
        .ok_or(crate::transaction::MappingOutcome::Rejected)
}

/// Map verified traits using legacy exact and wildcard semantics.
pub fn map_roles(rules: &[ClaimMapping], traits: &Traits) -> Vec<String> {
    let mut roles = BTreeSet::new();
    for rule in rules {
        let Some(values) = traits.get(&rule.claim) else {
            continue;
        };
        for value in values {
            if legacy_match(&rule.value, value).is_some() {
                for role in &rule.roles {
                    roles.insert(role.clone());
                }
            }
        }
    }
    roles.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn traits(pairs: &[(&str, &[&str])]) -> Traits {
        pairs
            .iter()
            .map(|(k, vs)| {
                (
                    k.to_string(),
                    vs.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                )
            })
            .collect()
    }

    fn rule(claim: &str, value: &str, roles: &[&str]) -> ClaimMapping {
        ClaimMapping {
            claim: claim.into(),
            value: value.into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn exact_match_yields_roles() {
        let rules = vec![rule("groups", "engineering", &["viewer", "dev"])];
        let t = traits(&[("groups", &["engineering"])]);
        let mut roles = map_roles(&rules, &t);
        roles.sort();
        assert_eq!(roles, vec!["dev", "viewer"]);
    }

    #[test]
    fn wildcard_matches_any_nonempty_value() {
        let rules = vec![rule("groups", "*", &["viewer"])];
        let t = traits(&[("groups", &["whatever"])]);
        assert_eq!(map_roles(&rules, &t), vec!["viewer"]);
    }

    #[test]
    fn wildcard_does_not_match_empty_claim() {
        let rules = vec![rule("groups", "*", &["viewer"])];
        let t = traits(&[("groups", &[])]);
        // No rule matched and groups is empty -> no roles.
        assert!(map_roles(&rules, &t).is_empty());
    }

    #[test]
    fn multiple_rules_union_and_dedup() {
        let rules = vec![
            rule("groups", "eng", &["viewer", "dev"]),
            rule("department", "platform", &["dev", "admin"]),
        ];
        let t = traits(&[("groups", &["eng"]), ("department", &["platform"])]);
        let mut roles = map_roles(&rules, &t);
        roles.sort();
        assert_eq!(roles, vec!["admin", "dev", "viewer"]);
    }

    #[test]
    fn raw_groups_are_not_local_roles() {
        let rules = vec![rule("groups", "nonexistent", &["viewer"])];
        let t = traits(&[("groups", &["team-a", "team-b"])]);
        assert!(map_roles(&rules, &t).is_empty());
    }

    #[test]
    fn no_rules_and_no_groups_is_empty() {
        let t = traits(&[("email", &["a@example.com"])]);
        assert!(map_roles(&[], &t).is_empty());
    }

    #[test]
    fn non_groups_claim_matching_works() {
        // A rule can match a claim other than groups (all string claims populate traits).
        let rules = vec![rule("department", "security", &["auditor"])];
        let t = traits(&[("department", &["security"])]);
        assert_eq!(map_roles(&rules, &t), vec!["auditor"]);
    }

    #[test]
    fn rules_deserialize_from_yaml_shape() -> TestResult {
        let json = serde_json::json!({
            "claim": "groups", "value": "engineering", "roles": ["viewer", "dev"]
        });
        let parsed: ClaimMapping = serde_json::from_value(json)?;
        assert_eq!(parsed.claim, "groups");
        assert_eq!(parsed.roles, vec!["viewer", "dev"]);
        Ok(())
    }
    #[test]
    fn ordered_capture_substitution_and_trait_transform_are_bounded() -> TestResult {
        let policy = MappingPolicy {
            rules: vec![rule("department", "eng-{capture}", &["team-$1"])],
            approved_roles: vec!["team-Platform".into()],
            transforms: vec![TraitTransform {
                claim: "department".into(),
                add: vec!["engineering".into()],
                drop: false,
                normalize: true,
            }],
        };
        let input = traits(&[("department", &["eng-Platform"])]);
        let allowed = ["team-Platform"].into_iter().map(str::to_string).collect();
        let result = evaluate_mapping(&policy, &input, &allowed)
            .map_err(|_| "mapping evaluation unexpectedly rejected")?;
        assert_eq!(result.roles, vec!["team-Platform"]);
        assert_eq!(
            result.traits["department"],
            vec!["eng-platform", "engineering"]
        );
        assert_eq!(result.explanation.matched_rule_ids, vec!["r0"]);
        Ok(())
    }

    #[test]
    fn evaluator_rejects_forbidden_target_and_missing_input() {
        let policy = MappingPolicy {
            rules: vec![rule("groups", "admins", &["root"])],
            approved_roles: vec!["viewer".into()],
            transforms: Vec::new(),
        };
        let allowed = ["viewer"].into_iter().map(str::to_string).collect();
        assert_eq!(
            evaluate_mapping(&policy, &traits(&[("groups", &["admins"])]), &allowed),
            Err(crate::transaction::MappingOutcome::ForbiddenTarget)
        );
        assert_eq!(
            evaluate_mapping(&policy, &traits(&[]), &allowed),
            Err(crate::transaction::MappingOutcome::MissingInput)
        );
    }

    #[test]
    fn evaluator_captures_every_value_and_unions_roles() -> TestResult {
        let policy = MappingPolicy {
            rules: vec![rule("groups", "team-{capture}", &["team-$1", "auditor"])],
            approved_roles: vec!["team-alpha".into(), "team-beta".into(), "auditor".into()],
            transforms: Vec::new(),
        };
        let live = ["team-alpha", "team-beta", "auditor"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let result = evaluate_mapping(
            &policy,
            &traits(&[("groups", &["team-alpha", "team-beta"])]),
            &live,
        )
        .map_err(|_| "test policy should match")?;
        assert_eq!(result.roles, vec!["auditor", "team-alpha", "team-beta"]);
        Ok(())
    }

    #[test]
    fn evaluator_distinguishes_forbidden_and_stale_targets() {
        let forbidden = MappingPolicy {
            rules: vec![rule("groups", "admins", &["root"])],
            approved_roles: vec!["viewer".into()],
            transforms: Vec::new(),
        };
        let live = ["viewer"].into_iter().map(str::to_string).collect();
        assert_eq!(
            evaluate_mapping(&forbidden, &traits(&[("groups", &["admins"])]), &live),
            Err(crate::transaction::MappingOutcome::ForbiddenTarget)
        );

        let stale = MappingPolicy {
            rules: vec![rule("groups", "admins", &["viewer"])],
            approved_roles: vec!["viewer".into()],
            transforms: Vec::new(),
        };
        let live = BTreeSet::new();
        assert_eq!(
            evaluate_mapping(&stale, &traits(&[("groups", &["admins"])]), &live),
            Err(crate::transaction::MappingOutcome::StaleTarget)
        );
    }

    #[test]
    fn evaluator_rejects_protected_and_missing_released_traits() {
        let protected = MappingPolicy {
            rules: vec![rule("groups", "*", &["viewer"])],
            approved_roles: vec!["viewer".into()],
            transforms: vec![TraitTransform {
                claim: "roles".into(),
                add: Vec::new(),
                drop: false,
                normalize: false,
            }],
        };
        let live = ["viewer"].into_iter().map(str::to_string).collect();
        assert_eq!(
            evaluate_mapping(&protected, &traits(&[("groups", &["member"])]), &live),
            Err(crate::transaction::MappingOutcome::ForbiddenTarget)
        );

        let missing = MappingPolicy {
            rules: vec![rule("groups", "*", &["viewer"])],
            approved_roles: vec!["viewer".into()],
            transforms: vec![TraitTransform {
                claim: "email".into(),
                add: Vec::new(),
                drop: false,
                normalize: false,
            }],
        };
        assert_eq!(
            evaluate_mapping(&missing, &traits(&[("groups", &["member"])]), &live),
            Err(crate::transaction::MappingOutcome::MissingReleasedTrait)
        );
    }

    #[test]
    fn legacy_mapping_treats_braces_as_literal_syntax() {
        let rules = vec![rule("groups", "team-{capture}", &["viewer"])];
        assert_eq!(
            map_roles(&rules, &traits(&[("groups", &["team-{capture}"])])),
            vec!["viewer"]
        );
        assert!(map_roles(&rules, &traits(&[("groups", &["team-alpha"])])).is_empty());
    }
}
pub mod transaction;

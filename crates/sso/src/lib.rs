//! SSO connector role mapping (design.md §3.9; Requirement 16.3-4).
//!
//! After an OIDC ID token is verified, every string claim is populated into the identity's
//! [`Traits`]. [`map_roles`] then evaluates the connector's `claims_to_roles` rules in order and
//! unions the matched roles. A rule matches when the named claim contains the rule's `value`, or any
//! non-empty value when `value == "*"`. If no rule matches, the raw values of the `groups` claim are
//! used as role names (backward-compatible). An empty result means login should be denied.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod oidc;

use pw_identity::Traits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Default claim used for the no-rule-matched fallback.
pub const DEFAULT_GROUPS_CLAIM: &str = "groups";

/// One `claims_to_roles` rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

/// Map identity traits to roles using ordered rules, with a `groups`-claim fallback.
pub fn map_roles(rules: &[ClaimMapping], traits: &Traits, groups_claim: &str) -> Vec<String> {
    let mut roles: BTreeSet<String> = BTreeSet::new();
    let mut matched = false;

    for rule in rules {
        if let Some(values) = traits.get(&rule.claim) {
            let hit = if rule.value == "*" {
                !values.is_empty()
            } else {
                values.iter().any(|v| v == &rule.value)
            };
            if hit {
                matched = true;
                for r in &rule.roles {
                    roles.insert(r.clone());
                }
            }
        }
    }

    if !matched {
        if let Some(groups) = traits.get(groups_claim) {
            for g in groups {
                roles.insert(g.clone());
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
        let mut roles = map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM);
        roles.sort();
        assert_eq!(roles, vec!["dev", "viewer"]);
    }

    #[test]
    fn wildcard_matches_any_nonempty_value() {
        let rules = vec![rule("groups", "*", &["viewer"])];
        let t = traits(&[("groups", &["whatever"])]);
        assert_eq!(map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM), vec!["viewer"]);
    }

    #[test]
    fn wildcard_does_not_match_empty_claim() {
        let rules = vec![rule("groups", "*", &["viewer"])];
        let t = traits(&[("groups", &[])]);
        // No rule matched and groups is empty -> no roles.
        assert!(map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM).is_empty());
    }

    #[test]
    fn multiple_rules_union_and_dedup() {
        let rules = vec![
            rule("groups", "eng", &["viewer", "dev"]),
            rule("department", "platform", &["dev", "admin"]),
        ];
        let t = traits(&[("groups", &["eng"]), ("department", &["platform"])]);
        let mut roles = map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM);
        roles.sort();
        assert_eq!(roles, vec!["admin", "dev", "viewer"]);
    }

    #[test]
    fn fallback_to_raw_groups_when_no_rule_matches() {
        let rules = vec![rule("groups", "nonexistent", &["viewer"])];
        let t = traits(&[("groups", &["team-a", "team-b"])]);
        let mut roles = map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM);
        roles.sort();
        assert_eq!(roles, vec!["team-a", "team-b"]);
    }

    #[test]
    fn no_rules_and_no_groups_is_empty() {
        let t = traits(&[("email", &["a@example.com"])]);
        assert!(map_roles(&[], &t, DEFAULT_GROUPS_CLAIM).is_empty());
    }

    #[test]
    fn non_groups_claim_matching_works() {
        // A rule can match a claim other than groups (all string claims populate traits).
        let rules = vec![rule("department", "security", &["auditor"])];
        let t = traits(&[("department", &["security"])]);
        assert_eq!(map_roles(&rules, &t, DEFAULT_GROUPS_CLAIM), vec!["auditor"]);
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
}

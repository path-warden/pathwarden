//! SSO connector role mapping (design.md §3.9; Requirement 16.3-4).
//!
//! After an OIDC ID token is verified, approved claims are populated into identity traits.
//! [`map_roles`] evaluates explicit connector rules and unions the matched roles. An empty result
//! means login is denied; external group names are never treated as local roles.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod diagnostic;
pub mod oidc;
pub mod registry;
pub mod resource;

use pw_identity::Traits;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// One `claims_to_roles` rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimMapping {
    pub claim: String,
    pub value: String,
    pub roles: Vec<String>,
}

/// Map verified traits to roles using only explicit connector rules.
pub fn map_roles(rules: &[ClaimMapping], traits: &Traits) -> Vec<String> {
    let mut roles: BTreeSet<String> = BTreeSet::new();
    for rule in rules {
        if let Some(values) = traits.get(&rule.claim) {
            let hit = if rule.value == "*" {
                !values.is_empty()
            } else {
                values.iter().any(|value| value == &rule.value)
            };
            if hit {
                roles.extend(rule.roles.iter().cloned());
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
}
pub mod transaction;

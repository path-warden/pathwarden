//! SCIM 2.0 user-group provisioning and group→role resolution (design.md §3.10; Requirement 19).
//!
//! SCIM groups are stored at `/usergroups/default/<name>`. At certificate-issuance time, the roles
//! a user gains from group membership are computed by [`resolve_group_roles`] and merged into the
//! user's role set (Requirement 19.3). The HTTP CRUD surface (`/scim/v2/Users`, `/scim/v2/Groups`)
//! composes this type with the backend; this crate owns the data model and the merge logic.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]
pub mod workforce_groups;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A provisioned user.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScimUser {
    #[serde(rename = "userName")]
    pub name: String,
    #[serde(default, rename = "displayName")]
    pub display_name: String,
    #[serde(default, rename = "externalId")]
    pub external_id: String,
    #[serde(default = "default_active")]
    pub active: bool,
}

fn default_active() -> bool {
    true
}

/// A provisioned user group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserGroup {
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub external_id: String,
    #[serde(default)]
    pub members: Vec<String>,
}

impl UserGroup {
    pub fn new(name: impl Into<String>) -> Self {
        UserGroup {
            name: name.into(),
            display_name: String::new(),
            external_id: String::new(),
            members: Vec::new(),
        }
    }
    pub fn contains(&self, username: &str) -> bool {
        self.members.iter().any(|m| m == username)
    }
}

/// Resolve the roles a user gains from group membership. For each group containing `username`, the
/// roles bound to that group's name (via `bindings`) are unioned and de-duplicated.
pub fn resolve_group_roles(
    groups: &[UserGroup],
    username: &str,
    bindings: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut roles: BTreeSet<String> = BTreeSet::new();
    for group in groups {
        if group.contains(username) {
            if let Some(group_roles) = bindings.get(&group.name) {
                for r in group_roles {
                    roles.insert(r.clone());
                }
            }
        }
    }
    roles.into_iter().collect()
}

/// Merge group-derived roles into an existing role set (de-duplicated, stable order).
pub fn merge_roles(base: &[String], extra: &[String]) -> Vec<String> {
    let mut set: BTreeSet<String> = base.iter().cloned().collect();
    set.extend(extra.iter().cloned());
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn group(name: &str, members: &[&str]) -> UserGroup {
        UserGroup {
            name: name.into(),
            display_name: name.into(),
            external_id: String::new(),
            members: members.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn bindings(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(g, rs)| (g.to_string(), rs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    #[test]
    fn member_gains_bound_roles() {
        let groups = vec![group("engineering", &["alice", "bob"])];
        let b = bindings(&[("engineering", &["viewer", "dev"])]);
        let mut roles = resolve_group_roles(&groups, "alice", &b);
        roles.sort();
        assert_eq!(roles, vec!["dev", "viewer"]);
    }

    #[test]
    fn multiple_group_memberships_union() {
        let groups = vec![
            group("engineering", &["alice"]),
            group("oncall", &["alice"]),
        ];
        let b = bindings(&[("engineering", &["dev"]), ("oncall", &["admin", "dev"])]);
        let mut roles = resolve_group_roles(&groups, "alice", &b);
        roles.sort();
        assert_eq!(roles, vec!["admin", "dev"]);
    }

    #[test]
    fn non_member_gains_nothing() {
        let groups = vec![group("engineering", &["bob"])];
        let b = bindings(&[("engineering", &["dev"])]);
        assert!(resolve_group_roles(&groups, "alice", &b).is_empty());
    }

    #[test]
    fn group_without_binding_yields_nothing() {
        let groups = vec![group("misc", &["alice"])];
        let b = bindings(&[("engineering", &["dev"])]);
        assert!(resolve_group_roles(&groups, "alice", &b).is_empty());
    }

    #[test]
    fn merge_roles_dedups() {
        let merged = merge_roles(
            &["viewer".into(), "dev".into()],
            &["dev".into(), "admin".into()],
        );
        assert_eq!(merged, vec!["admin", "dev", "viewer"]);
    }

    #[test]
    fn usergroup_serde_roundtrip() -> TestResult {
        let g = UserGroup {
            name: "engineering".into(),
            display_name: "Engineering".into(),
            external_id: "00g1".into(),
            members: vec!["alice".into()],
        };
        let json = serde_json::to_string(&g)?;
        let back: UserGroup = serde_json::from_str(&json)?;
        assert_eq!(g, back);
        Ok(())
    }
}

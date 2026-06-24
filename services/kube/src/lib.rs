//! Kubernetes relay: identity impersonation header construction (design.md §3.10; Requirement 12).
//!
//! After deriving identity from the verified client certificate and passing the RBAC kube check, the
//! relay forwards the request to the upstream API server with `Impersonate-User` and the union of
//! `Impersonate-Group` headers mapped from the caller's pathwarden roles. This crate owns that
//! mapping; the HTTP forwarding composes it.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Compute the de-duplicated union of Kubernetes groups for a caller's roles.
pub fn impersonation_groups(
    roles: &[String],
    role_kube_groups: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for role in roles {
        if let Some(mapped) = role_kube_groups.get(role) {
            for g in mapped {
                groups.insert(g.clone());
            }
        }
    }
    groups.into_iter().collect()
}

/// Build the impersonation headers to attach to the upstream request.
pub fn impersonation_headers(
    username: &str,
    roles: &[String],
    role_kube_groups: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, String)> {
    let mut headers = vec![("Impersonate-User".to_string(), username.to_string())];
    for group in impersonation_groups(roles, role_kube_groups) {
        headers.push(("Impersonate-Group".to_string(), group));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        pairs
            .iter()
            .map(|(r, gs)| (r.to_string(), gs.iter().map(|s| s.to_string()).collect()))
            .collect()
    }

    fn roles(rs: &[&str]) -> Vec<String> {
        rs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn single_role_maps_to_groups() {
        let m = map(&[("dev", &["developers", "viewers"])]);
        let mut g = impersonation_groups(&roles(&["dev"]), &m);
        g.sort();
        assert_eq!(g, vec!["developers", "viewers"]);
    }

    #[test]
    fn multiple_roles_union_and_dedup() {
        let m = map(&[("dev", &["developers", "viewers"]), ("ops", &["viewers", "admins"])]);
        let mut g = impersonation_groups(&roles(&["dev", "ops"]), &m);
        g.sort();
        assert_eq!(g, vec!["admins", "developers", "viewers"]);
    }

    #[test]
    fn unmapped_role_contributes_nothing() {
        let m = map(&[("dev", &["developers"])]);
        assert!(impersonation_groups(&roles(&["unknown"]), &m).is_empty());
    }

    #[test]
    fn headers_include_user_and_groups() {
        let m = map(&[("dev", &["developers"])]);
        let headers = impersonation_headers("alice", &roles(&["dev"]), &m);
        assert!(headers.contains(&("Impersonate-User".to_string(), "alice".to_string())));
        assert!(headers.contains(&("Impersonate-Group".to_string(), "developers".to_string())));
    }

    #[test]
    fn headers_with_no_groups_still_set_user() {
        let m = map(&[]);
        let headers = impersonation_headers("bob", &roles(&["x"]), &m);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Impersonate-User");
    }
}

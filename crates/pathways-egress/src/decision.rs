//! The pure egress policy core (design.md §3.7; Requirement 10.1, 10.2, 10.6).
//!
//! This is the security-relevant decision logic, deliberately free of any TUN/OS dependency so it can
//! be exhaustively unit-tested. Given a destination host and the [`EgressPolicy`] (plus the set of
//! known internal pathwarden app names), [`classify`] returns what to do with the flow.

use pw_pathways::{EgressMode, EgressPolicy};
use std::collections::BTreeSet;

/// What the interceptor should do with an outbound flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressDecision {
    /// Route to an internal pathwarden app of this name (via an app tunnel, creds injected proxy-side).
    InternalApp(String),
    /// Forward (NAT) to the external destination.
    ForwardExternal,
    /// Deny the flow (fail-closed).
    Drop,
}

/// Decide the fate of a flow to `dest` under `policy`. `internal_apps` is the set of pathwarden app
/// names this Pathway may reach internally.
pub fn classify(
    dest: &str,
    policy: &EgressPolicy,
    internal_apps: &BTreeSet<String>,
) -> EgressDecision {
    let dest = dest.trim().trim_end_matches('.').to_ascii_lowercase();
    if internal_apps.contains(&dest) {
        return EgressDecision::InternalApp(dest);
    }
    match policy.mode {
        EgressMode::Unrestricted => EgressDecision::ForwardExternal,
        EgressMode::Restricted => {
            if policy
                .allowed
                .iter()
                .any(|entry| domain_matches(&dest, entry))
            {
                EgressDecision::ForwardExternal
            } else {
                EgressDecision::Drop
            }
        }
    }
}

/// Whether `dest` matches an allow-list `entry`: an exact match, or a proper subdomain of it. This
/// deliberately rejects look-alikes (`evil-example.com` does NOT match `example.com`).
fn domain_matches(dest: &str, entry: &str) -> bool {
    let entry = entry.trim().trim_end_matches('.').to_ascii_lowercase();
    if entry.is_empty() {
        return false;
    }
    dest == entry || dest.ends_with(&format!(".{entry}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apps(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn internal_app_takes_precedence() {
        let policy = EgressPolicy::restricted(vec![]);
        assert_eq!(
            classify("grafana", &policy, &apps(&["grafana"])),
            EgressDecision::InternalApp("grafana".into())
        );
    }

    #[test]
    fn unrestricted_forwards_everything_external() {
        let policy = EgressPolicy::unrestricted();
        assert_eq!(
            classify("anything.example.com", &policy, &apps(&[])),
            EgressDecision::ForwardExternal
        );
    }

    #[test]
    fn restricted_allows_exact_and_subdomain() {
        let policy = EgressPolicy::restricted(vec!["example.com".into()]);
        assert_eq!(
            classify("example.com", &policy, &apps(&[])),
            EgressDecision::ForwardExternal
        );
        assert_eq!(
            classify("api.example.com", &policy, &apps(&[])),
            EgressDecision::ForwardExternal
        );
    }

    #[test]
    fn restricted_drops_off_list_and_lookalikes() {
        let policy = EgressPolicy::restricted(vec!["example.com".into()]);
        // Off-list:
        assert_eq!(
            classify("other.com", &policy, &apps(&[])),
            EgressDecision::Drop
        );
        // Near-miss look-alike must NOT match (this is the key boundary):
        assert_eq!(
            classify("evil-example.com", &policy, &apps(&[])),
            EgressDecision::Drop
        );
        // Suffix-but-not-subdomain must NOT match:
        assert_eq!(
            classify("example.com.evil.com", &policy, &apps(&[])),
            EgressDecision::Drop
        );
    }

    #[test]
    fn restricted_empty_allowlist_drops_all_external() {
        let policy = EgressPolicy::restricted(vec![]);
        assert_eq!(
            classify("example.com", &policy, &apps(&[])),
            EgressDecision::Drop
        );
    }

    #[test]
    fn matching_is_case_and_trailing_dot_insensitive() {
        let policy = EgressPolicy::restricted(vec!["Example.COM".into()]);
        assert_eq!(
            classify("API.example.com.", &policy, &apps(&[])),
            EgressDecision::ForwardExternal
        );
    }
}

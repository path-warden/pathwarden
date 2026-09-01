//! The interceptor's stub DNS resolver (design.md §3.7; Requirement 10.5).
//!
//! The agent injects itself as the guest resolver. Internal pathwarden app names resolve to stable
//! **interceptor-local** addresses it owns on the TUN (so the subsequent connection is captured and
//! policy-mediated); external names are resolved or denied per the egress policy. Resolution is thus
//! itself policy-mediated, with no guest `/etc/resolv.conf` change beyond what the runtime injects.

use crate::decision::{classify, EgressDecision};
use pw_pathways::EgressPolicy;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// The result of resolving a guest DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// An internal app, mapped to an interceptor-local address the agent captures.
    Local(Ipv4Addr),
    /// An allowed external name to resolve upstream.
    Passthrough(String),
    /// Denied by policy.
    Denied,
}

/// Maps internal app names to interceptor-local addresses and answers guest queries per policy.
pub struct DnsResolver {
    internal_apps: BTreeSet<String>,
    policy: EgressPolicy,
}

impl DnsResolver {
    pub fn new(internal_apps: BTreeSet<String>, policy: EgressPolicy) -> Self {
        DnsResolver {
            internal_apps,
            policy,
        }
    }

    /// The stable interceptor-local address assigned to an internal app. Derived deterministically
    /// from the app's position in the (sorted) internal set, in the CGNAT range `100.64.0.0/10`.
    fn local_addr_for(&self, name: &str) -> Option<Ipv4Addr> {
        let idx = self.internal_apps.iter().position(|a| a == name)?;
        // 100.64.0.1 .. (one address per app; ample for a single Pathway).
        let host = (idx as u32) + 1;
        Some(Ipv4Addr::from(0x6440_0000 | (host & 0x0000_FFFF)))
    }

    /// Answer a guest query for `name`.
    pub fn resolve(&self, name: &str) -> Resolution {
        let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
        match classify(&normalized, &self.policy, &self.internal_apps) {
            EgressDecision::InternalApp(app) => match self.local_addr_for(&app) {
                Some(addr) => Resolution::Local(addr),
                None => Resolution::Denied,
            },
            EgressDecision::ForwardExternal => Resolution::Passthrough(normalized),
            EgressDecision::Drop => Resolution::Denied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

    fn apps(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn internal_app_resolves_to_stable_local_address() -> TestResult {
        let r = DnsResolver::new(
            apps(&["grafana", "vault"]),
            EgressPolicy::restricted(vec![]),
        );
        let a = r.resolve("grafana");
        // Stable across calls.
        assert_eq!(a, r.resolve("grafana"));
        let Resolution::Local(ip) = a else {
            return Err(std::io::Error::other("internal app did not resolve locally").into());
        };
        assert!(ip.octets()[0] == 100); // CGNAT range
                                        // Distinct apps get distinct addresses.
        assert_ne!(r.resolve("grafana"), r.resolve("vault"));
        Ok(())
    }

    #[test]
    fn external_name_denied_under_restricted_without_allow() {
        let r = DnsResolver::new(apps(&[]), EgressPolicy::restricted(vec![]));
        assert_eq!(r.resolve("example.com"), Resolution::Denied);
    }

    #[test]
    fn external_name_passed_through_when_allowed() {
        let r = DnsResolver::new(
            apps(&[]),
            EgressPolicy::restricted(vec!["example.com".into()]),
        );
        assert_eq!(
            r.resolve("api.example.com"),
            Resolution::Passthrough("api.example.com".into())
        );
    }

    #[test]
    fn unrestricted_passes_external_through() {
        let r = DnsResolver::new(apps(&[]), EgressPolicy::unrestricted());
        assert_eq!(
            r.resolve("anything.test"),
            Resolution::Passthrough("anything.test".into())
        );
    }
}

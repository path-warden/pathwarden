//! Kubernetes access service (design.md §3.10; Requirement 12).
//!
//! The service derives the caller's identity from the verified client certificate ([`verify`],
//! Requirement 12.1), enforces the RBAC kube-access check, and forwards to the upstream API server
//! ([`forward`]) with `Impersonate-User` and the de-duplicated union of `Impersonate-Group` headers
//! mapped from the caller's pathwarden roles (Requirement 12.2). This module owns the role→groups
//! mapping and the [`authorize_kube`] / [`serve_kube`] composition; the submodules own certificate
//! verification and HTTP forwarding.
//!
//! Scaffold status (task 17.1): certificate-based identity, the RBAC kube check, and impersonating
//! forwarding are implemented and unit-tested here. Wiring the service into the reverse tunnel
//! (`pathward-proxy-kube` routing), inventory registration of the `kube_cluster` resource, and the
//! `POST /kube/v1/kubeconfig` endpoint (Requirement 12.3) compose these pieces in the server binary
//! and are tracked separately.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

pub mod forward;
pub mod relay;
pub mod verify;

use pw_errs::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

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

/// Authorize a kube request and produce the impersonation headers to inject: enforce the RBAC
/// kube-access check for `cluster` (Requirement 12.1), then return the `Impersonate-*` headers derived
/// from the identity's roles (Requirement 12.2). Returns the RBAC error (`AccessDenied`) on denial, so
/// no headers are produced and the caller does not forward the request.
pub fn authorize_kube(
    checker: &dyn pw_rbac::Checker,
    id: &pw_identity::Identity,
    cluster: &pw_rbac::KubeCluster,
    role_kube_groups: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<(String, String)>> {
    let groups = impersonation_groups(&id.roles, role_kube_groups);
    checker.check_kube_access(id, cluster, &groups)?;
    Ok(impersonation_headers(
        &id.username,
        &id.roles,
        role_kube_groups,
    ))
}

/// Serve one kube API connection end-to-end: derive identity from the presented client certificate
/// (`cert_der`, verified against the cluster CA), enforce the RBAC kube-access check for `cluster`,
/// and — on success — forward `downstream` to the upstream API server at `upstream_addr`, injecting
/// the caller's impersonation headers on every request (Requirement 12.1-12.2). When `audit` is set,
/// exec/port-forward requests emit `kube.exec`/`kube.exec.end`/`kube.portforward` events carrying the
/// caller identity (Requirement 12.4). A denied request returns before any bytes reach the upstream.
#[allow(clippy::too_many_arguments)]
pub async fn serve_kube<D>(
    downstream: D,
    cert_der: &[u8],
    verifier: &verify::KubeCertVerifier,
    checker: &dyn pw_rbac::Checker,
    cluster: &pw_rbac::KubeCluster,
    role_kube_groups: &BTreeMap<String, Vec<String>>,
    upstream_addr: &str,
    audit: Option<Arc<dyn pw_audit::Log>>,
) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin,
{
    let id = verifier.verify(cert_der)?;
    let headers = authorize_kube(checker, &id, cluster, role_kube_groups)?;
    let ctx = audit.map(|log| forward::KubeAuditCtx {
        log,
        user: id.username.clone(),
        cluster: cluster.name.clone(),
    });
    forward::serve_kube_http(downstream, upstream_addr, &headers, ctx.as_ref()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;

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
        let m = map(&[
            ("dev", &["developers", "viewers"]),
            ("ops", &["viewers", "admins"]),
        ]);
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

    use pw_identity::{Identity, Traits};
    use pw_rbac::{Action, KubeCluster, LabelSelector, ResourceKind, Role, RoleChecker, Rule};

    fn kube_role() -> Role {
        Role {
            name: "kube-dev".into(),
            allow: vec![Rule {
                resources: vec![ResourceKind::KubeCluster],
                actions: vec![Action::Read],
                labels: LabelSelector::default(),
            }],
            deny: Vec::new(),
            session_ttl: None,
            require_mfa: false,
        }
    }

    fn ident(username: &str, rs: &[&str]) -> Identity {
        Identity {
            username: username.into(),
            roles: roles(rs),
            traits: Traits::new(),
            mfa_verified: false,
        }
    }

    fn cluster() -> KubeCluster {
        KubeCluster {
            name: "prod".into(),
            labels: Default::default(),
        }
    }

    #[test]
    fn authorize_allows_and_returns_impersonation_headers() -> TestResult {
        // Requirement 12.1-12.2: an identity with a kube role passes the RBAC check and gets the
        // Impersonate-User + mapped Impersonate-Group headers.
        let checker = RoleChecker::new(vec![kube_role()]);
        let m = map(&[("kube-dev", &["developers", "viewers"])]);
        let headers = authorize_kube(&checker, &ident("alice", &["kube-dev"]), &cluster(), &m)?;
        assert!(headers.contains(&("Impersonate-User".to_string(), "alice".to_string())));
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k == "Impersonate-Group")
                .count(),
            2
        );
        Ok(())
    }

    #[test]
    fn authorize_denies_without_kube_access() {
        // Deny-by-default: an identity lacking the kube role is refused, yielding no headers.
        let checker = RoleChecker::new(vec![kube_role()]);
        let m = map(&[("kube-dev", &["developers"])]);
        let res = authorize_kube(&checker, &ident("mallory", &["other"]), &cluster(), &m);
        assert!(matches!(res, Err(pw_errs::Error::AccessDenied(_))));
    }
}

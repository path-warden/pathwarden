//! Per-role Pathway resource policy (design.md §3.1; Requirement 11.3).
//!
//! RBAC governs *who* may act on Pathways and ownership; this policy governs *resource ceilings,
//! backends, egress modes, and delegatable roles*. Limits are configured per role; the effective
//! limit for a caller is the **most-permissive union** across all their roles. A caller holding no
//! limit-granting role gets the fully-restrictive baseline (no backend allowed), so an operator must
//! explicitly enable Pathways for a role.

use pw_config::{PathwayLimitsConfig, PathwaysConfig};
use pw_errs::{Error, Result};
use pw_pathways::{EgressMode, PathwaySpec};
use std::collections::{BTreeMap, HashSet};

/// The resolved limits for a caller. `None` on an optional field means "no restriction"; a `Some`
/// value is a ceiling/allow-set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Allowed backends; `None` = any registered backend.
    pub allowed_backends: Option<HashSet<String>>,
    /// `None` = unlimited.
    pub max_vcpus: Option<u32>,
    pub max_mem_mib: Option<u32>,
    pub max_disk_mib: Option<u32>,
    /// Max concurrently-live Pathways for the owner; `None` = unlimited.
    pub max_per_owner: Option<u32>,
    /// Allowed egress modes; `None` = any.
    pub allowed_egress: Option<HashSet<EgressMode>>,
    /// Roles this caller may delegate into a Pathway.
    pub delegatable: HashSet<String>,
}

impl EffectiveLimits {
    /// The fully-restrictive baseline: nothing allowed. Each contributing role widens it.
    fn restrictive() -> Self {
        EffectiveLimits {
            allowed_backends: Some(HashSet::new()),
            max_vcpus: Some(0),
            max_mem_mib: Some(0),
            max_disk_mib: Some(0),
            max_per_owner: Some(0),
            allowed_egress: Some(HashSet::new()),
            delegatable: HashSet::new(),
        }
    }

    /// Validate a spec against these limits, returning the first violation as `BadParameter`.
    pub fn check_spec(&self, spec: &PathwaySpec) -> Result<()> {
        if let Some(backends) = &self.allowed_backends {
            if !backends.contains(&spec.backend) {
                return Err(Error::bad_parameter(format!(
                    "backend '{}' not permitted by policy",
                    spec.backend
                )));
            }
        }
        check_ceiling("vcpus", spec.vcpus, self.max_vcpus)?;
        check_ceiling("mem_mib", spec.mem_mib, self.max_mem_mib)?;
        check_ceiling("disk_mib", spec.disk_mib, self.max_disk_mib)?;
        self.check_egress(&spec.egress)
    }

    pub(crate) fn check_egress(&self, policy: &pw_pathways::EgressPolicy) -> Result<()> {
        if let Some(modes) = &self.allowed_egress {
            if !modes.contains(&policy.mode) {
                return Err(Error::bad_parameter(format!(
                    "egress mode {:?} not permitted by policy",
                    policy.mode
                )));
            }
        }
        Ok(())
    }
}

fn check_ceiling(name: &str, value: u32, ceiling: Option<u32>) -> Result<()> {
    if let Some(max) = ceiling {
        if value > max {
            return Err(Error::bad_parameter(format!(
                "{name} {value} exceeds policy ceiling {max}"
            )));
        }
    }
    Ok(())
}

/// The Pathways resource policy: per-role limits plus the cluster-wide live cap.
#[derive(Debug, Clone, Default)]
pub struct PathwayPolicy {
    role_limits: BTreeMap<String, RoleLimits>,
    /// Cluster-wide cap on live Pathways; `None` = unlimited.
    max_total: Option<u32>,
}

/// One role's configured limits, parsed from config (`None`/empty = unset for that field).
#[derive(Debug, Clone)]
struct RoleLimits {
    backends: Option<HashSet<String>>,
    max_vcpus: Option<u32>,
    max_mem_mib: Option<u32>,
    max_disk_mib: Option<u32>,
    max_per_owner: Option<u32>,
    egress_modes: Option<HashSet<EgressMode>>,
    delegatable: HashSet<String>,
}

fn opt_u32(v: u32) -> Option<u32> {
    if v == 0 {
        None
    } else {
        Some(v)
    }
}

fn opt_set(v: &[String]) -> Option<HashSet<String>> {
    if v.is_empty() {
        None
    } else {
        Some(v.iter().cloned().collect())
    }
}

fn parse_egress_modes(v: &[String]) -> Result<Option<HashSet<EgressMode>>> {
    if v.is_empty() {
        return Ok(None);
    }
    let mut set = HashSet::new();
    for m in v {
        match m.as_str() {
            "restricted" => set.insert(EgressMode::Restricted),
            "unrestricted" => set.insert(EgressMode::Unrestricted),
            other => {
                return Err(Error::bad_parameter(format!(
                    "unknown egress mode in policy: {other}"
                )))
            }
        };
    }
    Ok(Some(set))
}

impl RoleLimits {
    fn from_config(c: &PathwayLimitsConfig) -> Result<Self> {
        Ok(RoleLimits {
            backends: opt_set(&c.backends),
            max_vcpus: opt_u32(c.max_vcpus),
            max_mem_mib: opt_u32(c.max_mem_mib),
            max_disk_mib: opt_u32(c.max_disk_mib),
            max_per_owner: opt_u32(c.max_per_owner),
            egress_modes: parse_egress_modes(&c.egress_modes)?,
            delegatable: c.delegatable_roles.iter().cloned().collect(),
        })
    }
}

/// Widen an optional allow-set: `None` (any) on either side stays `None`; otherwise union.
fn widen_set(
    acc: Option<HashSet<String>>,
    role: &Option<HashSet<String>>,
) -> Option<HashSet<String>> {
    match (acc, role) {
        (None, _) | (_, None) => None,
        (Some(mut a), Some(r)) => {
            a.extend(r.iter().cloned());
            Some(a)
        }
    }
}

fn widen_egress(
    acc: Option<HashSet<EgressMode>>,
    role: &Option<HashSet<EgressMode>>,
) -> Option<HashSet<EgressMode>> {
    match (acc, role) {
        (None, _) | (_, None) => None,
        (Some(mut a), Some(r)) => {
            a.extend(r.iter().copied());
            Some(a)
        }
    }
}

/// Widen an optional ceiling: `None` (unlimited) on either side stays `None`; otherwise the max.
fn widen_max(acc: Option<u32>, role: Option<u32>) -> Option<u32> {
    match (acc, role) {
        (None, _) | (_, None) => None,
        (Some(a), Some(r)) => Some(a.max(r)),
    }
}

impl PathwayPolicy {
    /// Build from configuration.
    pub fn from_config(cfg: &PathwaysConfig) -> Result<Self> {
        let mut role_limits = BTreeMap::new();
        for (role, c) in &cfg.role_limits {
            role_limits.insert(role.clone(), RoleLimits::from_config(c)?);
        }
        Ok(PathwayPolicy {
            role_limits,
            max_total: cfg.max_total.and_then(opt_u32),
        })
    }

    /// The cluster-wide live cap, if any.
    pub fn max_total(&self) -> Option<u32> {
        self.max_total
    }

    /// The most-permissive union of limits across `roles`.
    pub fn effective(&self, roles: &[String]) -> EffectiveLimits {
        let mut eff = EffectiveLimits::restrictive();
        for role in roles {
            let Some(rl) = self.role_limits.get(role) else {
                continue;
            };
            eff.allowed_backends = widen_set(eff.allowed_backends, &rl.backends);
            eff.max_vcpus = widen_max(eff.max_vcpus, rl.max_vcpus);
            eff.max_mem_mib = widen_max(eff.max_mem_mib, rl.max_mem_mib);
            eff.max_disk_mib = widen_max(eff.max_disk_mib, rl.max_disk_mib);
            eff.max_per_owner = widen_max(eff.max_per_owner, rl.max_per_owner);
            eff.allowed_egress = widen_egress(eff.allowed_egress, &rl.egress_modes);
            eff.delegatable.extend(rl.delegatable.iter().cloned());
        }
        eff
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use pw_config::PathwayLimitsConfig;
    use pw_pathways::{EgressPolicy, ImageSource, NetworkMode};

    fn cfg() -> PathwaysConfig {
        let mut role_limits = std::collections::BTreeMap::new();
        role_limits.insert(
            "small".to_string(),
            PathwayLimitsConfig {
                backends: vec!["mock".into()],
                max_vcpus: 2,
                max_mem_mib: 1024,
                max_disk_mib: 0,
                max_per_owner: 1,
                egress_modes: vec!["restricted".into()],
                delegatable_roles: vec!["viewer".into()],
            },
        );
        role_limits.insert(
            "big".to_string(),
            PathwayLimitsConfig {
                backends: vec!["firecracker".into()],
                max_vcpus: 8,
                max_mem_mib: 8192,
                max_disk_mib: 0,
                max_per_owner: 5,
                egress_modes: vec!["unrestricted".into()],
                delegatable_roles: vec!["dev".into()],
            },
        );
        PathwaysConfig {
            max_total: Some(50),
            role_limits,
            ..Default::default()
        }
    }

    fn spec(backend: &str, vcpus: u32) -> PathwaySpec {
        PathwaySpec {
            backend: backend.into(),
            image: ImageSource::Oci("x".into()),
            vcpus,
            mem_mib: 512,
            disk_mib: 0,
            network: NetworkMode::InMemory,
            egress: EgressPolicy::restricted(vec![]),
            labels: Default::default(),
            ttl_secs: 60,
            identity: None,
        }
    }

    #[test]
    fn unknown_role_gets_restrictive_baseline() -> TestResult {
        let p = PathwayPolicy::from_config(&cfg())?;
        let eff = p.effective(&["stranger".into()]);
        // No backend allowed -> any create is rejected.
        assert!(eff.check_spec(&spec("mock", 1)).is_err());
        assert_eq!(eff.delegatable.len(), 0);
        Ok(())
    }

    #[test]
    fn single_role_limits_apply() -> TestResult {
        let p = PathwayPolicy::from_config(&cfg())?;
        let eff = p.effective(&["small".into()]);
        assert!(eff.check_spec(&spec("mock", 2)).is_ok());
        assert!(
            eff.check_spec(&spec("mock", 3)).is_err(),
            "over vcpu ceiling"
        );
        assert!(
            eff.check_spec(&spec("firecracker", 1)).is_err(),
            "backend not allowed"
        );
        assert!(eff.delegatable.contains("viewer"));
        Ok(())
    }

    #[test]
    fn multiple_roles_take_most_permissive_union() -> TestResult {
        let p = PathwayPolicy::from_config(&cfg())?;
        let eff = p.effective(&["small".into(), "big".into()]);
        // Backends: union of both.
        assert!(eff.check_spec(&spec("mock", 2)).is_ok());
        assert!(eff.check_spec(&spec("firecracker", 8)).is_ok());
        // vcpu ceiling is the max (8).
        assert!(eff.check_spec(&spec("firecracker", 8)).is_ok());
        assert!(eff.check_spec(&spec("firecracker", 9)).is_err());
        // per-owner is the max (5).
        assert_eq!(eff.max_per_owner, Some(5));
        // Delegatable is the union.
        assert!(eff.delegatable.contains("viewer") && eff.delegatable.contains("dev"));
        // Egress allows both modes now.
        let mut unrestricted = spec("mock", 1);
        unrestricted.egress = EgressPolicy::unrestricted();
        assert!(eff.check_spec(&unrestricted).is_ok());
        Ok(())
    }

    #[test]
    fn zero_ceiling_in_config_means_unlimited_for_that_dimension() -> TestResult {
        let p = PathwayPolicy::from_config(&cfg())?;
        let eff = p.effective(&["small".into()]);
        // max_disk_mib was 0 in config => unlimited => any disk passes.
        let mut big_disk = spec("mock", 1);
        big_disk.disk_mib = 1_000_000;
        assert!(eff.check_spec(&big_disk).is_ok());
        assert_eq!(eff.max_disk_mib, None);
        Ok(())
    }

    #[test]
    fn max_total_parsed() -> TestResult {
        let p = PathwayPolicy::from_config(&cfg())?;
        assert_eq!(p.max_total(), Some(50));
        Ok(())
    }
}

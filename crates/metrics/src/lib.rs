//! Lightweight cluster metrics (specs/admin-web-ui; Requirement 12).
//!
//! Deliberately dependency-free beyond serde: a handful of atomic **counters** for cumulative
//! events (certs issued, auth failures, Pathways created) plus an on-demand **snapshot** whose
//! gauges are derived from the live structures (relay pool, host registry, Pathway store) at read
//! time. Deriving gauges on read — rather than mirroring them into separate atomics — guarantees the
//! values the console shows are consistent with the enumeration endpoints (Requirement 12.3).
//!
//! The crate avoids depending on `pw-tunnel`/`pw-pathways-*` to stay leaf-level and fast to compile;
//! callers extract the primitives ([`HostUtil`], status strings, counts) and pass them to
//! [`MetricsSnapshot::assemble`].
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

/// Cumulative event counters, incremented at the relevant call sites across services.
#[derive(Debug, Default)]
pub struct Metrics {
    auth_certs_issued: AtomicU64,
    auth_failures: AtomicU64,
    pathways_created: AtomicU64,
    sso_successes: AtomicU64,
    sso_failures: AtomicU64,
    okta_delivery_failures: AtomicU64,
    okta_assignments_drained: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a successfully-issued certificate.
    pub fn incr_cert_issued(&self) {
        self.auth_certs_issued.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an authentication failure.
    pub fn incr_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a created Pathway.
    pub fn incr_pathway_created(&self) {
        self.pathways_created.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_sso_result(&self, success: bool) {
        let counter = if success {
            &self.sso_successes
        } else {
            &self.sso_failures
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn incr_okta_delivery_failure(&self) {
        self.okta_delivery_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn incr_okta_assignment_drained(&self) {
        self.okta_assignments_drained.fetch_add(1, Ordering::Relaxed);
    }

    pub fn sso_results(&self) -> (u64, u64) {
        (
            self.sso_successes.load(Ordering::Relaxed),
            self.sso_failures.load(Ordering::Relaxed),
        )
    }

    pub fn certs_issued(&self) -> u64 {
        self.auth_certs_issued.load(Ordering::Relaxed)
    }
    pub fn auth_failures(&self) -> u64 {
        self.auth_failures.load(Ordering::Relaxed)
    }
    pub fn pathways_created(&self) -> u64 {
        self.pathways_created.load(Ordering::Relaxed)
    }
}

/// Per-host capacity utilization, extracted from a host registry entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostUtil {
    pub in_use: u32,
    /// `0` means the host advertises unbounded capacity (contributes 0 to the total).
    pub capacity: u32,
}

/// One live Pathway's metric dimensions (status + backend), for the snapshot breakdowns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathwayMetric {
    pub status: String,
    pub backend: String,
}

/// A point-in-time view of cluster metrics for the admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub relays_connected: usize,
    pub hosts_connected: usize,
    pub host_capacity_in_use: u32,
    pub host_capacity_total: u32,
    /// Live Pathway counts keyed by status string (e.g. `ready`, `pending`).
    pub pathways_by_status: BTreeMap<String, usize>,
    /// Live Pathway counts keyed by backend name (e.g. `mock`, `firecracker`, `remote`).
    pub pathways_by_backend: BTreeMap<String, usize>,
    /// Connected relay counts keyed by kind (`cluster_node`, `pathway`).
    pub relays_by_kind: BTreeMap<String, usize>,
    pub connectors_configured: usize,
    pub auth_certs_issued: u64,
    pub auth_failures: u64,
    pub pathways_created: u64,
    pub sso_successes: u64,
    pub sso_failures: u64,
    #[serde(default)]
    pub okta_delivery_failures: u64,
    #[serde(default)]
    pub okta_assignments_drained: u64,
}

impl MetricsSnapshot {
    /// Assemble a snapshot from the cumulative counters plus primitives extracted from the live
    /// structures: one [`PathwayMetric`] per live Pathway, one kind string per connected relay, and
    /// per-host utilization.
    pub fn assemble(
        m: &Metrics,
        relay_kinds: &[String],
        hosts: &[HostUtil],
        pathways: &[PathwayMetric],
        connectors_configured: usize,
    ) -> Self {
        let host_capacity_in_use = hosts.iter().map(|h| h.in_use).sum();
        let host_capacity_total = hosts.iter().map(|h| h.capacity).sum();
        let mut pathways_by_status: BTreeMap<String, usize> = BTreeMap::new();
        let mut pathways_by_backend: BTreeMap<String, usize> = BTreeMap::new();
        for p in pathways {
            *pathways_by_status.entry(p.status.clone()).or_insert(0) += 1;
            *pathways_by_backend.entry(p.backend.clone()).or_insert(0) += 1;
        }
        let mut relays_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for k in relay_kinds {
            *relays_by_kind.entry(k.clone()).or_insert(0) += 1;
        }
        MetricsSnapshot {
            relays_connected: relay_kinds.len(),
            hosts_connected: hosts.len(),
            host_capacity_in_use,
            host_capacity_total,
            pathways_by_status,
            pathways_by_backend,
            relays_by_kind,
            connectors_configured,
            auth_certs_issued: m.certs_issued(),
            auth_failures: m.auth_failures(),
            pathways_created: m.pathways_created(),
            sso_successes: m.sso_results().0,
            sso_failures: m.sso_results().1,
            okta_delivery_failures: m.okta_delivery_failures.load(Ordering::Relaxed),
            okta_assignments_drained: m.okta_assignments_drained.load(Ordering::Relaxed),
        }
    }

    /// Render as Prometheus text-exposition format (version 0.0.4).
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        let gauge = |out: &mut String, name: &str, help: &str, val: u64| {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {val}\n"
            ));
        };
        let counter = |out: &mut String, name: &str, help: &str, val: u64| {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {val}\n"
            ));
        };
        gauge(
            &mut out,
            "pathwarden_relays_connected",
            "Connected relays",
            self.relays_connected as u64,
        );
        gauge(
            &mut out,
            "pathwarden_hosts_connected",
            "Connected host agents",
            self.hosts_connected as u64,
        );
        gauge(
            &mut out,
            "pathwarden_host_capacity_in_use",
            "Reserved host slots",
            self.host_capacity_in_use as u64,
        );
        gauge(
            &mut out,
            "pathwarden_host_capacity_total",
            "Total bounded host slots",
            self.host_capacity_total as u64,
        );
        gauge(
            &mut out,
            "pathwarden_connectors_configured",
            "Configured SSO connectors",
            self.connectors_configured as u64,
        );
        counter(
            &mut out,
            "pathwarden_sso_results_total",
            "Successful SSO authentications",
            self.sso_successes,
        );
        counter(
            &mut out,
            "pathwarden_sso_failures_total",
            "Failed SSO authentications",
            self.sso_failures,
        );
        counter(&mut out, "pathwarden_okta_delivery_failures_total", "Accepted assignment delivery failure observations", self.okta_delivery_failures);
        counter(&mut out, "pathwarden_okta_assignments_drained_total", "Accepted terminal assignment drain transitions", self.okta_assignments_drained);
        // Per-status Pathway gauges with a label.
        out.push_str("# HELP pathwarden_pathways Live Pathways by status\n# TYPE pathwarden_pathways gauge\n");
        for (status, count) in &self.pathways_by_status {
            out.push_str(&format!(
                "pathwarden_pathways{{status=\"{status}\"}} {count}\n"
            ));
        }
        // Per-backend Pathway gauges.
        out.push_str("# HELP pathwarden_pathways_backend Live Pathways by backend\n# TYPE pathwarden_pathways_backend gauge\n");
        for (backend, count) in &self.pathways_by_backend {
            out.push_str(&format!(
                "pathwarden_pathways_backend{{backend=\"{backend}\"}} {count}\n"
            ));
        }
        // Per-kind relay gauges.
        out.push_str(
            "# HELP pathwarden_relays Connected relays by kind\n# TYPE pathwarden_relays gauge\n",
        );
        for (kind, count) in &self.relays_by_kind {
            out.push_str(&format!("pathwarden_relays{{kind=\"{kind}\"}} {count}\n"));
        }
        counter(
            &mut out,
            "pathwarden_auth_certs_issued",
            "Certificates issued",
            self.auth_certs_issued,
        );
        counter(
            &mut out,
            "pathwarden_auth_failures",
            "Authentication failures",
            self.auth_failures,
        );
        counter(
            &mut out,
            "pathwarden_pathways_created",
            "Pathways created",
            self.pathways_created,
        );
        out
    }
}

/// Something that can produce a current [`MetricsSnapshot`]. The debug service reads this to serve
/// `/metrics`; the admin console reads it to serve `/admin/v1/metrics`, so both surfaces share one
/// source of truth.
#[async_trait]
pub trait MetricsSource: Send + Sync {
    async fn snapshot(&self) -> pw_errs::Result<MetricsSnapshot>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_increment() {
        let m = Metrics::new();
        assert_eq!(m.certs_issued(), 0);
        m.incr_cert_issued();
        m.incr_cert_issued();
        m.incr_auth_failure();
        m.incr_pathway_created();
        assert_eq!(m.certs_issued(), 2);
        assert_eq!(m.auth_failures(), 1);
        assert_eq!(m.pathways_created(), 1);
    }

    fn pw(status: &str, backend: &str) -> PathwayMetric {
        PathwayMetric {
            status: status.to_string(),
            backend: backend.to_string(),
        }
    }

    #[test]
    fn assemble_derives_gauges_consistently() {
        let m = Metrics::new();
        m.incr_cert_issued();
        let hosts = [
            HostUtil {
                in_use: 1,
                capacity: 4,
            },
            HostUtil {
                in_use: 2,
                capacity: 0,
            }, // unbounded contributes 0 to total
        ];
        let relays = vec![
            "cluster_node".to_string(),
            "cluster_node".to_string(),
            "pathway".to_string(),
        ];
        let pathways = vec![
            pw("ready", "mock"),
            pw("ready", "firecracker"),
            pw("pending", "mock"),
        ];
        let snap = MetricsSnapshot::assemble(&m, &relays, &hosts, &pathways, 2);

        assert_eq!(snap.relays_connected, 3);
        assert_eq!(snap.relays_by_kind.get("cluster_node"), Some(&2));
        assert_eq!(snap.relays_by_kind.get("pathway"), Some(&1));
        assert_eq!(snap.hosts_connected, 2);
        assert_eq!(snap.host_capacity_in_use, 3); // 1 + 2
        assert_eq!(snap.host_capacity_total, 4); // 4 + 0
        assert_eq!(snap.pathways_by_status.get("ready"), Some(&2));
        assert_eq!(snap.pathways_by_status.get("pending"), Some(&1));
        assert_eq!(snap.pathways_by_backend.get("mock"), Some(&2));
        assert_eq!(snap.pathways_by_backend.get("firecracker"), Some(&1));
        assert_eq!(snap.connectors_configured, 2);
        assert_eq!(snap.auth_certs_issued, 1);
    }

    #[test]
    fn empty_snapshot_has_zero_gauges() {
        let snap = MetricsSnapshot::assemble(&Metrics::new(), &[], &[], &[], 0);
        assert_eq!(snap.relays_connected, 0);
        assert_eq!(snap.host_capacity_total, 0);
        assert!(snap.pathways_by_status.is_empty());
        assert!(snap.pathways_by_backend.is_empty());
    }

    #[test]
    fn prometheus_text_includes_metrics() {
        let hosts = [HostUtil {
            in_use: 1,
            capacity: 4,
        }];
        let relays = vec!["cluster_node".to_string(); 5];
        let pathways = vec![pw("ready", "mock")];
        let snap = MetricsSnapshot::assemble(&Metrics::new(), &relays, &hosts, &pathways, 1);
        let text = snap.to_prometheus();
        assert!(text.contains("pathwarden_relays_connected 5"));
        assert!(text.contains("pathwarden_pathways{status=\"ready\"} 1"));
        assert!(text.contains("pathwarden_pathways_backend{backend=\"mock\"} 1"));
        assert!(text.contains("pathwarden_relays{kind=\"cluster_node\"} 5"));
        assert!(text.contains("# TYPE pathwarden_auth_certs_issued counter"));
    }
}

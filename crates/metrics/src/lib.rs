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

/// A point-in-time view of cluster metrics for the admin console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub relays_connected: usize,
    pub hosts_connected: usize,
    pub host_capacity_in_use: u32,
    pub host_capacity_total: u32,
    /// Live Pathway counts keyed by status string (e.g. `ready`, `pending`).
    pub pathways_by_status: BTreeMap<String, usize>,
    pub connectors_configured: usize,
    pub auth_certs_issued: u64,
    pub auth_failures: u64,
    pub pathways_created: u64,
}

impl MetricsSnapshot {
    /// Assemble a snapshot from the cumulative counters plus primitives extracted from the live
    /// structures. `pathway_statuses` is one status string per live Pathway.
    pub fn assemble(
        m: &Metrics,
        relays_connected: usize,
        hosts: &[HostUtil],
        pathway_statuses: &[String],
        connectors_configured: usize,
    ) -> Self {
        let host_capacity_in_use = hosts.iter().map(|h| h.in_use).sum();
        let host_capacity_total = hosts.iter().map(|h| h.capacity).sum();
        let mut pathways_by_status: BTreeMap<String, usize> = BTreeMap::new();
        for s in pathway_statuses {
            *pathways_by_status.entry(s.clone()).or_insert(0) += 1;
        }
        MetricsSnapshot {
            relays_connected,
            hosts_connected: hosts.len(),
            host_capacity_in_use,
            host_capacity_total,
            pathways_by_status,
            connectors_configured,
            auth_certs_issued: m.certs_issued(),
            auth_failures: m.auth_failures(),
            pathways_created: m.pathways_created(),
        }
    }

    /// Render as Prometheus text-exposition format (version 0.0.4).
    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        let gauge = |out: &mut String, name: &str, help: &str, val: u64| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n{name} {val}\n"));
        };
        let counter = |out: &mut String, name: &str, help: &str, val: u64| {
            out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} counter\n{name} {val}\n"));
        };
        gauge(&mut out, "pathwarden_relays_connected", "Connected relays", self.relays_connected as u64);
        gauge(&mut out, "pathwarden_hosts_connected", "Connected host agents", self.hosts_connected as u64);
        gauge(&mut out, "pathwarden_host_capacity_in_use", "Reserved host slots", self.host_capacity_in_use as u64);
        gauge(&mut out, "pathwarden_host_capacity_total", "Total bounded host slots", self.host_capacity_total as u64);
        gauge(&mut out, "pathwarden_connectors_configured", "Configured SSO connectors", self.connectors_configured as u64);
        // Per-status Pathway gauges with a label.
        out.push_str("# HELP pathwarden_pathways Live Pathways by status\n# TYPE pathwarden_pathways gauge\n");
        for (status, count) in &self.pathways_by_status {
            out.push_str(&format!("pathwarden_pathways{{status=\"{status}\"}} {count}\n"));
        }
        counter(&mut out, "pathwarden_auth_certs_issued", "Certificates issued", self.auth_certs_issued);
        counter(&mut out, "pathwarden_auth_failures", "Authentication failures", self.auth_failures);
        counter(&mut out, "pathwarden_pathways_created", "Pathways created", self.pathways_created);
        out
    }
}

/// Something that can produce a current [`MetricsSnapshot`]. The debug service reads this to serve
/// `/metrics`; the admin console reads it to serve `/admin/v1/metrics`, so both surfaces share one
/// source of truth.
#[async_trait]
pub trait MetricsSource: Send + Sync {
    async fn snapshot(&self) -> MetricsSnapshot;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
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

    #[test]
    fn assemble_derives_gauges_consistently() {
        let m = Metrics::new();
        m.incr_cert_issued();
        let hosts = [
            HostUtil { in_use: 1, capacity: 4 },
            HostUtil { in_use: 2, capacity: 0 }, // unbounded contributes 0 to total
        ];
        let statuses = vec![
            "ready".to_string(),
            "ready".to_string(),
            "pending".to_string(),
        ];
        let snap = MetricsSnapshot::assemble(&m, 3, &hosts, &statuses, 2);

        assert_eq!(snap.relays_connected, 3);
        assert_eq!(snap.hosts_connected, 2);
        assert_eq!(snap.host_capacity_in_use, 3); // 1 + 2
        assert_eq!(snap.host_capacity_total, 4); // 4 + 0
        assert_eq!(snap.pathways_by_status.get("ready"), Some(&2));
        assert_eq!(snap.pathways_by_status.get("pending"), Some(&1));
        assert_eq!(snap.connectors_configured, 2);
        assert_eq!(snap.auth_certs_issued, 1);
    }

    #[test]
    fn empty_snapshot_has_zero_gauges() {
        let snap = MetricsSnapshot::assemble(&Metrics::new(), 0, &[], &[], 0);
        assert_eq!(snap.relays_connected, 0);
        assert_eq!(snap.host_capacity_total, 0);
        assert!(snap.pathways_by_status.is_empty());
    }

    #[test]
    fn prometheus_text_includes_metrics() {
        let hosts = [HostUtil { in_use: 1, capacity: 4 }];
        let statuses = vec!["ready".to_string()];
        let snap = MetricsSnapshot::assemble(&Metrics::new(), 5, &hosts, &statuses, 1);
        let text = snap.to_prometheus();
        assert!(text.contains("pathwarden_relays_connected 5"));
        assert!(text.contains("pathwarden_pathways{status=\"ready\"} 1"));
        assert!(text.contains("# TYPE pathwarden_auth_certs_issued counter"));
    }
}

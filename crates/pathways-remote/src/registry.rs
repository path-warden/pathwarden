//! The host-agent registry (design.md §3.5; Requirement 5.4, 5.5).
//!
//! Holds the live control-tunnel `Handle` for each registered host agent plus its advertised
//! capabilities/labels/capacity, and selects an eligible host for a new Pathway (label match +
//! capacity), failing closed when none qualifies.

use pw_errs::{Error, Result};
use pw_pathways::Capabilities;
use russh::server::Handle;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

/// The russh **server** handle to one host agent's control tunnel (the proxy is the SSH server and
/// opens channels toward the agent; teleport-parity-hardening Requirement 5).
pub type HostHandle = Handle;

/// A registered host agent.
pub struct HostEntry {
    pub handle: Arc<HostHandle>,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    /// Maximum concurrent Pathways this host advertises (`0` = unbounded).
    pub capacity: u32,
    /// Currently-reserved Pathways on this host (incremented at selection, released on teardown).
    pub in_use: AtomicU32,
}

impl HostEntry {
    pub fn new(
        handle: Arc<HostHandle>,
        caps: Capabilities,
        labels: BTreeMap<String, String>,
        capacity: u32,
    ) -> Self {
        HostEntry {
            handle,
            caps,
            labels,
            capacity,
            in_use: AtomicU32::new(0),
        }
    }
}

/// Atomically reserve a slot on a host: succeeds (and increments) only while under capacity. A
/// `capacity` of `0` is unbounded.
fn reserve(in_use: &AtomicU32, capacity: u32) -> bool {
    if capacity == 0 {
        in_use.fetch_add(1, Ordering::SeqCst);
        return true;
    }
    loop {
        let cur = in_use.load(Ordering::SeqCst);
        if cur >= capacity {
            return false;
        }
        if in_use
            .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            return true;
        }
    }
}

/// A read-only snapshot of one registered host agent, for the admin console. Carries the advertised
/// capabilities/labels/capacity and current utilization, but no live tunnel handle (specs/admin-web-ui;
/// Requirement 4.1, 16.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub host_id: String,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    pub capacity: u32,
    pub in_use: u32,
    /// `true` when `capacity == 0` (the host advertises unbounded concurrency).
    pub unbounded: bool,
}

/// Registry of live host agents, keyed by host id (certificate identity).
#[derive(Default)]
pub struct HostRegistry {
    hosts: RwLock<BTreeMap<String, HostEntry>>,
}

impl HostRegistry {
    pub fn new() -> Self {
        HostRegistry {
            hosts: RwLock::new(BTreeMap::new()),
        }
    }

    /// Register (or replace) a host agent's live tunnel.
    pub async fn register(&self, host_id: impl Into<String>, entry: HostEntry) {
        self.hosts.write().await.insert(host_id.into(), entry);
    }

    /// Remove a host agent (on disconnect).
    pub async fn remove(&self, host_id: &str) {
        self.hosts.write().await.remove(host_id);
    }

    /// The live handle for a host, if registered.
    pub async fn handle(&self, host_id: &str) -> Result<Arc<HostHandle>> {
        self.hosts
            .read()
            .await
            .get(host_id)
            .map(|e| e.handle.clone())
            .ok_or_else(|| Error::unavailable(format!("host agent '{host_id}' not connected")))
    }

    /// Snapshot every registered host agent for the admin console (Requirement 4.1). The `BTreeMap`
    /// yields hosts already sorted by id; `in_use` reads the live reservation counter. No tunnel
    /// handle is exposed.
    pub async fn list(&self) -> Vec<HostInfo> {
        self.hosts
            .read()
            .await
            .iter()
            .map(|(id, e)| HostInfo {
                host_id: id.clone(),
                caps: e.caps.clone(),
                labels: e.labels.clone(),
                capacity: e.capacity,
                in_use: e.in_use.load(Ordering::SeqCst),
                unbounded: e.capacity == 0,
            })
            .collect()
    }

    /// Number of registered hosts.
    pub async fn len(&self) -> usize {
        self.hosts.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.hosts.read().await.is_empty()
    }

    /// Select an eligible host whose labels are a superset of `required` and which is under capacity,
    /// atomically reserving a slot. Fails closed if none qualifies (Requirement 5.5). The caller must
    /// [`release`](Self::release) the slot when the Pathway is torn down (or on provision failure).
    pub async fn select(
        &self,
        required: &BTreeMap<String, String>,
    ) -> Result<(String, Arc<HostHandle>)> {
        let hosts = self.hosts.read().await;
        for (id, entry) in hosts.iter() {
            if labels_match(required, &entry.labels) && reserve(&entry.in_use, entry.capacity) {
                return Ok((id.clone(), entry.handle.clone()));
            }
        }
        Err(Error::unavailable("no eligible host agent available"))
    }

    /// Release a previously-reserved slot on `host_id` (saturating; a missing host is a no-op).
    pub async fn release(&self, host_id: &str) {
        let hosts = self.hosts.read().await;
        if let Some(entry) = hosts.get(host_id) {
            if entry
                .in_use
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    Some(v.saturating_sub(1))
                })
                .is_err()
            {
                tracing::warn!(host_id, "host reservation release update was rejected");
            }
        }
    }
}

/// Every key in `required` must be present in `have` with an equal value.
fn labels_match(required: &BTreeMap<String, String>, have: &BTreeMap<String, String>) -> bool {
    required
        .iter()
        .all(|(k, v)| have.get(k).is_some_and(|hv| hv == v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use pw_test_support::TestResult;
    use pw_tunnel::{ChannelHandler, RwStream};

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn caps() -> Capabilities {
        Capabilities {
            image_kinds: Vec::new(),
            network_modes: Vec::new(),
            max_vcpus: 8,
            max_mem_mib: 8192,
            max_disk_mib: 0,
            supports_restricted_egress: true,
            supports_snapshot: false,
        }
    }

    /// A no-op channel handler so we can stand up a relay the proxy side can connect to.
    struct Noop;
    #[async_trait]
    impl ChannelHandler for Noop {
        async fn handle(&self, _stream: Box<dyn RwStream>) -> Result<()> {
            Ok(())
        }
    }

    /// Build a live `HostHandle` over an in-memory duplex (mirrors the tunnel crate's test setup).
    async fn host_handle() -> TestResult<Arc<HostHandle>> {
        let (relay_io, proxy_io) = tokio::io::duplex(65_536);
        let host_key = pw_tunnel::generate_host_key()?;
        tokio::spawn(async move {
            if let Err(error) =
                pw_tunnel::serve_relay_with(relay_io, host_key, Arc::new(Noop)).await
            {
                tracing::debug!(%error, "test relay stopped");
            }
        });
        Ok(Arc::new(
            pw_tunnel::serve_proxy_server(proxy_io, None).await?.handle,
        ))
    }

    #[tokio::test]
    async fn list_reports_capacity_and_utilization() -> TestResult {
        let reg = HostRegistry::new();
        reg.register(
            "host-a",
            HostEntry::new(host_handle().await?, caps(), labels(&[("zone", "a")]), 2),
        )
        .await;
        reg.register(
            "host-b",
            HostEntry::new(host_handle().await?, caps(), labels(&[]), 0),
        )
        .await;

        // Reserve one slot on host-a so in_use is observable.
        let (picked, _) = reg.select(&labels(&[("zone", "a")])).await?;
        assert_eq!(picked, "host-a");

        let listed = reg.list().await;
        assert_eq!(listed.len(), 2);
        // BTreeMap order: host-a then host-b.
        let a = &listed[0];
        assert_eq!(a.host_id, "host-a");
        assert_eq!(a.capacity, 2);
        assert_eq!(a.in_use, 1);
        assert!(!a.unbounded);
        assert_eq!(a.labels.get("zone").map(String::as_str), Some("a"));

        let b = &listed[1];
        assert_eq!(b.host_id, "host-b");
        assert_eq!(b.capacity, 0);
        assert_eq!(b.in_use, 0);
        assert!(b.unbounded, "capacity 0 must be reported as unbounded");
        Ok(())
    }

    #[tokio::test]
    async fn list_omits_removed_hosts() -> TestResult {
        let reg = HostRegistry::new();
        reg.register(
            "host-a",
            HostEntry::new(host_handle().await?, caps(), labels(&[]), 1),
        )
        .await;
        assert_eq!(reg.list().await.len(), 1);
        reg.remove("host-a").await;
        assert!(reg.list().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn list_is_empty_when_no_hosts() {
        let reg = HostRegistry::new();
        assert!(reg.list().await.is_empty());
    }

    #[test]
    fn label_matching_requires_superset() {
        assert!(labels_match(&labels(&[]), &labels(&[("zone", "a")])));
        assert!(labels_match(
            &labels(&[("zone", "a")]),
            &labels(&[("zone", "a"), ("k", "v")])
        ));
        assert!(!labels_match(
            &labels(&[("zone", "b")]),
            &labels(&[("zone", "a")])
        ));
        assert!(!labels_match(
            &labels(&[("missing", "x")]),
            &labels(&[("zone", "a")])
        ));
    }

    #[tokio::test]
    async fn select_fails_closed_when_empty() {
        let reg = HostRegistry::new();
        assert!(reg.is_empty().await);
        assert!(reg.select(&labels(&[])).await.is_err());
        assert!(reg.handle("ghost").await.is_err());
    }

    #[test]
    fn reserve_enforces_capacity() {
        let in_use = AtomicU32::new(0);
        // capacity 2: two reservations succeed, the third fails until one is released.
        assert!(reserve(&in_use, 2));
        assert!(reserve(&in_use, 2));
        assert!(!reserve(&in_use, 2));
        // saturating release frees a slot.
        assert!(in_use
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(
                v.saturating_sub(1)
            ))
            .is_ok());
        assert!(reserve(&in_use, 2));
        // capacity 0 is unbounded.
        let unbounded = AtomicU32::new(1000);
        assert!(reserve(&unbounded, 0));
    }
}

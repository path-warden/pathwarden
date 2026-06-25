//! The host-agent registry (design.md §3.5; Requirement 5.4, 5.5).
//!
//! Holds the live control-tunnel `Handle` for each registered host agent plus its advertised
//! capabilities/labels/capacity, and selects an eligible host for a new Pathway (label match +
//! capacity), failing closed when none qualifies.

use pw_errs::{Error, Result};
use pw_pathways::Capabilities;
use russh::client::Handle;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

/// The russh client handle to one host agent's control tunnel.
pub type HostHandle = Handle<pw_tunnel::ProxyHandler>;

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
            let _ = entry
                .in_use
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(v.saturating_sub(1)));
        }
    }
}

/// Every key in `required` must be present in `have` with an equal value.
fn labels_match(required: &BTreeMap<String, String>, have: &BTreeMap<String, String>) -> bool {
    required
        .iter()
        .all(|(k, v)| have.get(k).map(|hv| hv == v).unwrap_or(false))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn label_matching_requires_superset() {
        assert!(labels_match(&labels(&[]), &labels(&[("zone", "a")])));
        assert!(labels_match(&labels(&[("zone", "a")]), &labels(&[("zone", "a"), ("k", "v")])));
        assert!(!labels_match(&labels(&[("zone", "b")]), &labels(&[("zone", "a")])));
        assert!(!labels_match(&labels(&[("missing", "x")]), &labels(&[("zone", "a")])));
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
        let _ = in_use.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| Some(v.saturating_sub(1)));
        assert!(reserve(&in_use, 2));
        // capacity 0 is unbounded.
        let unbounded = AtomicU32::new(1000);
        assert!(reserve(&unbounded, 0));
    }
}

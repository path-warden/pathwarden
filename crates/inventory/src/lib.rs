//! Resource registry with TTL presence and real-time watch (design.md §3.8; Requirement 10.7, 13.6).
//!
//! Relays register resources (nodes, apps, kube clusters) with a TTL and heartbeat at half the TTL;
//! on disconnect the record expires gracefully. The registry is backed by the key-value backend so
//! presence survives auth restarts.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_backend::{Backend, Item, Watcher};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const RES_PREFIX: &str = "/resources/";

/// A registered resource.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    /// Resource kind, e.g. `node`, `app`, `kube_cluster`.
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub addr: String,
    /// Free-form per-kind spec (e.g. app `tcp_ports`, `public_addr`).
    #[serde(default)]
    pub spec: serde_json::Value,
}

impl Resource {
    pub fn new(kind: impl Into<String>, name: impl Into<String>) -> Self {
        Resource {
            kind: kind.into(),
            name: name.into(),
            labels: BTreeMap::new(),
            addr: String::new(),
            spec: serde_json::Value::Null,
        }
    }
}

/// The inventory contract.
#[async_trait]
pub trait Registry: Send + Sync {
    async fn register(&self, resource: Resource, ttl: Duration) -> Result<()>;
    async fn deregister(&self, kind: &str, name: &str) -> Result<()>;
    async fn list(&self, kind: &str) -> Result<Vec<Resource>>;
    async fn watch(&self, kind: &str) -> Result<Box<dyn Watcher>>;
}

fn kind_prefix(kind: &str) -> String {
    format!("{RES_PREFIX}{kind}/default/")
}
fn resource_key(kind: &str, name: &str) -> String {
    format!("{}{name}", kind_prefix(kind))
}
/// Upper bound for a half-open range over a kind prefix (`/` -> `0` is the next ASCII char).
fn kind_prefix_end(kind: &str) -> String {
    format!("{RES_PREFIX}{kind}/default0")
}

/// A [`Registry`] backed by the key-value backend.
pub struct BackendRegistry {
    backend: Arc<dyn Backend>,
}

impl BackendRegistry {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        BackendRegistry { backend }
    }
}

#[async_trait]
impl Registry for BackendRegistry {
    async fn register(&self, resource: Resource, ttl: Duration) -> Result<()> {
        let value = serde_json::to_vec(&resource)
            .map_err(|e| Error::internal(format!("resource encode: {e}")))?;
        let item = Item::new(resource_key(&resource.kind, &resource.name), value)
            .with_expiry(SystemTime::now() + ttl);
        self.backend.put(item).await?;
        Ok(())
    }

    async fn deregister(&self, kind: &str, name: &str) -> Result<()> {
        match self.backend.delete(&resource_key(kind, name)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn list(&self, kind: &str) -> Result<Vec<Resource>> {
        let items = self
            .backend
            .get_range(&kind_prefix(kind), &kind_prefix_end(kind), 0)
            .await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match serde_json::from_slice::<Resource>(&item.value) {
                Ok(r) => out.push(r),
                Err(e) => return Err(Error::internal(format!("resource decode: {e}"))),
            }
        }
        Ok(out)
    }

    async fn watch(&self, kind: &str) -> Result<Box<dyn Watcher>> {
        self.backend.watch(&kind_prefix(kind)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::{Event, MemoryBackend};
    use pw_test_support::TestResult;

    fn node(name: &str) -> Resource {
        let mut r = Resource::new("node", name);
        r.addr = format!("{name}:3022");
        r.labels.insert("env".into(), "prod".into());
        r
    }

    #[tokio::test]
    async fn register_and_list() -> TestResult {
        let reg = BackendRegistry::new(MemoryBackend::new());
        reg.register(node("n1"), Duration::from_secs(600)).await?;
        reg.register(node("n2"), Duration::from_secs(600)).await?;
        let nodes = reg.list("node").await?;
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().any(|n| n.name == "n1" && n.addr == "n1:3022"));
        Ok(())
    }

    #[tokio::test]
    async fn list_is_scoped_by_kind() -> TestResult {
        let reg = BackendRegistry::new(MemoryBackend::new());
        reg.register(node("n1"), Duration::from_secs(600)).await?;
        reg.register(Resource::new("app", "web"), Duration::from_secs(600))
            .await?;
        assert_eq!(reg.list("node").await?.len(), 1);
        assert_eq!(reg.list("app").await?.len(), 1);
        assert_eq!(reg.list("kube_cluster").await?.len(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn deregister_removes_resource() -> TestResult {
        let reg = BackendRegistry::new(MemoryBackend::new());
        reg.register(node("n1"), Duration::from_secs(600)).await?;
        reg.deregister("node", "n1").await?;
        assert_eq!(reg.list("node").await?.len(), 0);
        // Deregistering a missing resource is not an error (idempotent).
        assert!(reg.deregister("node", "ghost").await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn ttl_expiry_removes_presence() -> TestResult {
        let reg = BackendRegistry::new(MemoryBackend::new());
        reg.register(node("ephemeral"), Duration::from_millis(50))
            .await?;
        assert_eq!(reg.list("node").await?.len(), 1);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(reg.list("node").await?.len(), 0, "expired presence is gone");
        Ok(())
    }

    #[tokio::test]
    async fn watch_sees_registration() -> TestResult {
        let reg = BackendRegistry::new(MemoryBackend::new());
        let mut w = reg.watch("node").await?;
        reg.register(node("n1"), Duration::from_secs(600)).await?;
        let ev = tokio::time::timeout(Duration::from_secs(2), w.next())
            .await
            .map_err(|error| format!("inventory watch timed out: {error}"))?;
        assert!(matches!(ev, Some(Event::Put(_))));
        Ok(())
    }
}

//! The persisted [`Pathway`] record and its store over [`pw_backend::Backend`] (design.md §4.5, §4.6).
//!
//! Records live at `/pathways/<id>` with **no TTL** — the reaper deletes them only after teardown
//! completes, so `expires_at` (reclamation time) is independent of record deletion (Requirement 12.1).

use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use pw_pathways::{ComputeStatus, ConnectInfo, VmHandle};
use pw_rbac::Labels;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

/// Key prefix for all Pathway records.
pub const PATHWAY_PREFIX: &str = "/pathways/";

/// The owner-label key used for RBAC scoping.
pub const OWNER_LABEL: &str = "owner";

/// A persisted Pathway (design.md §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pathway {
    pub id: String,
    pub owner: String,
    pub backend: String,
    #[serde(default)]
    pub host_id: Option<String>,
    pub status: ComputeStatus,
    #[serde(default)]
    pub handle: Option<VmHandle>,
    pub spec_digest: String,
    #[serde(default)]
    pub connect: Option<ConnectInfo>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

impl Pathway {
    /// The backend key for this record.
    pub fn key(&self) -> String {
        format!("{PATHWAY_PREFIX}{}", self.id)
    }

    /// The RBAC labels for this Pathway (always includes `owner`).
    pub fn rbac_labels(&self) -> Labels {
        let mut l: Labels = self.labels.clone();
        l.insert(OWNER_LABEL.to_string(), self.owner.clone());
        l
    }

    /// The tunnel key the in-VM agent registers under.
    pub fn tunnel_key(&self) -> String {
        format!("pathway/{}", self.id)
    }
}

/// Persistence helper for [`Pathway`] records.
#[derive(Clone)]
pub struct PathwayStore {
    backend: Arc<dyn Backend>,
}

impl PathwayStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        PathwayStore { backend }
    }

    /// Upsert a record.
    pub async fn put(&self, p: &Pathway) -> Result<()> {
        let value =
            serde_json::to_vec(p).map_err(|e| Error::internal(format!("pathway encode: {e}")))?;
        self.backend.put(Item::new(p.key(), value)).await?;
        Ok(())
    }

    /// Fetch a record by id.
    pub async fn get(&self, id: &str) -> Result<Pathway> {
        let item = self.backend.get(&format!("{PATHWAY_PREFIX}{id}")).await?;
        serde_json::from_slice(&item.value)
            .map_err(|e| Error::internal(format!("pathway decode: {e}")))
    }

    /// Delete a record by id.
    pub async fn delete(&self, id: &str) -> Result<()> {
        self.backend.delete(&format!("{PATHWAY_PREFIX}{id}")).await
    }

    /// All persisted records (sorted by key).
    pub async fn list(&self) -> Result<Vec<Pathway>> {
        let (start, end) = prefix_range(PATHWAY_PREFIX);
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let p: Pathway = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("pathway decode: {e}")))?;
            out.push(p);
        }
        Ok(out)
    }

    /// All records owned by `owner`.
    pub async fn list_owned(&self, owner: &str) -> Result<Vec<Pathway>> {
        Ok(self
            .list()
            .await?
            .into_iter()
            .filter(|p| p.owner == owner)
            .collect())
    }

    /// Count of currently-live Pathways owned by `owner` (used for per-owner quota).
    pub async fn count_owner_live(&self, owner: &str) -> Result<usize> {
        Ok(self
            .list_owned(owner)
            .await?
            .into_iter()
            .filter(|p| p.status.is_live())
            .count())
    }

    /// Count of all currently-live Pathways (used for the cluster quota).
    pub async fn count_live(&self) -> Result<usize> {
        Ok(self
            .list()
            .await?
            .into_iter()
            .filter(|p| p.status.is_live())
            .count())
    }
}

/// The half-open `[start, end)` range covering all keys with `prefix`. `end` is `prefix` with its
/// last byte incremented, which is always > every `prefix`-extended key and < no shorter one.
fn prefix_range(prefix: &str) -> (String, String) {
    let mut end = prefix.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        prefix.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{prefix}\u{7f}")),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use std::time::Duration;

    fn pathway(id: &str, owner: &str, status: ComputeStatus) -> Pathway {
        Pathway {
            id: id.into(),
            owner: owner.into(),
            backend: "mock".into(),
            host_id: None,
            status,
            handle: None,
            spec_digest: "d".into(),
            connect: None,
            labels: BTreeMap::new(),
            created_at: SystemTime::now(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
        }
    }

    #[test]
    fn prefix_range_brackets_keys() {
        let (start, end) = prefix_range(PATHWAY_PREFIX);
        assert_eq!(start, "/pathways/");
        assert!("/pathways/abc" >= start.as_str());
        assert!("/pathways/abc" < end.as_str());
        assert!("/pathways/zzz" < end.as_str());
    }

    #[tokio::test]
    async fn put_get_delete_roundtrip() {
        let store = PathwayStore::new(MemoryBackend::new());
        let p = pathway("p1", "alice", ComputeStatus::Pending);
        store.put(&p).await.unwrap();
        assert_eq!(store.get("p1").await.unwrap(), p);
        store.delete("p1").await.unwrap();
        assert!(store.get("p1").await.is_err());
    }

    #[tokio::test]
    async fn owner_scoping_and_live_counts() {
        let store = PathwayStore::new(MemoryBackend::new());
        store
            .put(&pathway("p1", "alice", ComputeStatus::Ready))
            .await
            .unwrap();
        store
            .put(&pathway("p2", "alice", ComputeStatus::Terminated))
            .await
            .unwrap();
        store
            .put(&pathway("p3", "bob", ComputeStatus::Ready))
            .await
            .unwrap();

        assert_eq!(store.list().await.unwrap().len(), 3);
        assert_eq!(store.list_owned("alice").await.unwrap().len(), 2);
        // Only the Ready one is live for alice (Terminated is not).
        assert_eq!(store.count_owner_live("alice").await.unwrap(), 1);
        assert_eq!(store.count_live().await.unwrap(), 2);
    }

    #[test]
    fn rbac_labels_include_owner() {
        let p = pathway("p1", "alice", ComputeStatus::Ready);
        assert_eq!(
            p.rbac_labels().get("owner").map(String::as_str),
            Some("alice")
        );
        assert_eq!(p.tunnel_key(), "pathway/p1");
    }
}

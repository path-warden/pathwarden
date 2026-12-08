//! The persisted [`Pathway`] record and its store over [`pw_backend::Backend`] (design.md §4.5, §4.6).
//!
//! Records live at `/pathways/<id>` with **no TTL** — the reaper deletes them only after teardown
//! completes, so `expires_at` (reclamation time) is independent of record deletion (Requirement 12.1).

use pw_audit::Log;
use pw_backend::{Backend, Condition, Item};
use pw_errs::{Error, Result};
use pw_identity::HostBinding;
use pw_pathways::{ComputeStatus, ConnectInfo, VmHandle};
use pw_rbac::Labels;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

mod egress;
pub use egress::EgressPolicyRecord;
mod legacy;
pub use legacy::{LegacyQuarantine, LEGACY_QUARANTINE_MARKER, LEGACY_QUARANTINE_PREFIX};
mod operation;
pub(crate) use operation::{
    Admission, Operation, OperationKind, OperationState, Phase, ReservationRequest,
};
mod recovery;
pub(crate) use recovery::CleanupQueue;
pub use recovery::{CleanupStatus, RecoveryQuarantine, RecoveryTombstone};

pub const PATHWAY_PREFIX: &str = "/pathways/";
pub const RECOVERY_QUARANTINE_PREFIX: &str = "/pathway_recovery_quarantine/";
pub const RECOVERY_TOMBSTONE_PREFIX: &str = "/pathway_recovery_tombstone/";
pub const FORCE_HIDDEN_PREFIX: &str = "/pathway_force_hidden/";

/// Stable, generation-specific authority marker. It is created with the reservation and removed
/// with termination; mutable lifecycle status never participates in runtime lifetime admission.
pub const RUNTIME_AUTHORITY_PREFIX: &str = "/pathway_runtime_authority/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAuthorityRecord {
    pub pathway_id: String,
    pub generation: String,
    pub owner: String,
    pub operation_id: String,
    pub host_binding: Option<HostBinding>,
    pub expires_at: SystemTime,
}

impl RuntimeAuthorityRecord {
    pub fn key(&self) -> String {
        format!("{RUNTIME_AUTHORITY_PREFIX}{}", self.pathway_id)
    }
}


/// The owner-label key used for RBAC scoping.
pub const OWNER_LABEL: &str = "owner";

/// A persisted Pathway (design.md §4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pathway {
    pub id: String,
    /// The active mutation and immutable allocation generation. Legacy records are not adopted.
    pub operation_id: String,
    pub generation: String,
    pub owner: String,
    pub backend: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub host_binding: Option<HostBinding>,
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
    audit: Arc<dyn Log>,
}

#[derive(Serialize, Deserialize)]
struct StoredPathway<P = Pathway> {
    pathway: P,
    release: pw_audit::ReleaseRef,
}

impl PathwayStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self {
        PathwayStore { backend, audit }
    }


    fn ensure_bound(&self) -> Result<()> {
        if !self.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::access_denied(
                "Pathway store and audit must use the same backend",
            ));
        }
        Ok(())
    }
    async fn decode_released(&self, item: &Item) -> Result<Pathway> {
        self.ensure_bound()?;
        let stored: StoredPathway = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway release envelope"))?;
        let receipt = match self.audit.check_release(&stored.release).await {
            Ok(receipt) => receipt,
            Err(Error::NotFound(_)) => {
                return Err(Error::access_denied("Pathway acceptance missing"))
            }
            Err(error) => return Err(error),
        };
        if receipt.committed_revision != item.revision || stored.pathway.key() != item.key {
            return Err(Error::access_denied(
                "Pathway revision does not match accepted evidence",
            ));
        }
        self.validate_record_ownership(&stored.pathway).await?;

        Ok(stored.pathway)
    }


    /// Read the backend's authoritative watermark for admission predicates.
    pub async fn watermark(&self, checks: &[Condition]) -> Result<pw_backend::BackendWatermark> {
        self.ensure_bound()?;
        self.backend.watermark(checks).await
    }

    /// Fetch a record and the exact backend revision observed with it.
    pub async fn get_with_revision(&self, id: &str) -> Result<(Pathway, String)> {
        let item = self.backend.get(&format!("{PATHWAY_PREFIX}{id}")).await?;
        let pathway = match self.decode_released(&item).await {
            Ok(pathway) => pathway,
            Err(Error::AccessDenied(_)) => {
                self.quarantine_legacy(&item).await?;
                return Err(Error::access_denied("legacy pathway is quarantined"));
            }
            Err(error) => return Err(error),
        };
        Ok((pathway, item.revision))
    }

    /// Fetch a record by id.
    pub async fn get(&self, id: &str) -> Result<Pathway> {
        self.get_with_revision(id).await.map(|(pathway, _)| pathway)
    }

    /// All persisted records (sorted by key). Legacy records are fenced and skipped.
    pub async fn list(&self) -> Result<Vec<Pathway>> {
        let (start, end) = prefix_range(PATHWAY_PREFIX);
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match self.decode_released(&item).await {
                Ok(pathway) => out.push(pathway),
                Err(Error::AccessDenied(_)) => {
                    match self.quarantine_legacy(&item).await {
                        Ok(()) | Err(Error::AlreadyExists(_)) => continue,
                        Err(fence_error) => return Err(fence_error),
                    }
                }
                Err(error) => return Err(error),
            }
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
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_pathways::{EgressPolicy, ImageSource, NetworkMode, PathwaySpec, Placement};
    use std::time::Duration;

    pub(super) fn pathway(id: &str, owner: &str) -> Pathway {
        Pathway {
            id: id.into(),
            operation_id: format!("create-{id}"),
            generation: format!("generation-{id}"),
            owner: owner.into(),
            backend: "mock".into(),
            host_id: Some("local".into()),
            host_binding: None,
            status: ComputeStatus::Pending,
            handle: None,
            spec_digest: "digest".into(),
            connect: None,
            labels: BTreeMap::new(),
            created_at: SystemTime::now(),
            expires_at: SystemTime::now() + Duration::from_secs(600),
        }
    }

    pub(super) async fn admit(store: &PathwayStore, pathway: &Pathway) -> Result<Admission> {
        let spec = PathwaySpec {
            backend: "mock".into(),
            image: ImageSource::Oci("fixture".into()),
            vcpus: 1,
            mem_mib: 512,
            disk_mib: 512,
            network: NetworkMode::InMemory,
            egress: EgressPolicy::unrestricted(),
            labels: BTreeMap::new(),
            ttl_secs: 600,
            identity: None,
        };
        let placement = Placement {
            host_id: "local".into(),
            capacity: 2,
            checks: Vec::new(),
            host_binding: None,
        };
        store
            .admit(
                ReservationRequest {
                    pathway,
                    request_hash: "request",
                    spec: &spec,
                    placement: &placement,
                    owner_limit: Some(2),
                    cluster_limit: Some(10),
                },
                Vec::new(),
            )
            .await
    }

    #[tokio::test]
    async fn records_require_same_backend_accepted_actual_revisions() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend.clone(), audit.clone());
        let p = pathway("released", "alice");
        admit(&store, &p).await?;
        assert_eq!(store.get(&p.id).await?, p);
        let item = backend.get(&p.key()).await?;
        let foreign: Arc<dyn Backend> = MemoryBackend::new();
        foreign
            .put(Item::new(item.key.clone(), item.value.clone()))
            .await?;
        let crossed = PathwayStore::new(foreign, audit);
        assert!(matches!(
            crossed.get(&p.id).await,
            Err(Error::AccessDenied(_))
        ));
        assert!(matches!(
            admit(&crossed, &p).await,
            Err(Error::AccessDenied(_))
        ));
        backend.put(Item::new(item.key, item.value)).await?;
        assert!(matches!(
            store.get(&p.id).await,
            Err(Error::AccessDenied(_))
        ));
        assert!(store.list().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn legacy_records_cannot_be_implicitly_adopted_as_zero_usage() -> Result<()> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend.clone(), audit);
        let legacy = pathway("legacy", "alice");
        let mut value =
            serde_json::to_value(&legacy).map_err(|_| Error::internal("fixture encode"))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("operation_id");
            object.remove("generation");
        }
        backend
            .put(Item::new(
                legacy.key(),
                serde_json::to_vec(&value).map_err(|_| Error::internal("fixture encode"))?,
            ))
            .await?;
        assert!(matches!(
            admit(&store, &pathway("new", "alice")).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[test]
    fn caller_labels_cannot_override_the_resource_owner() {
        let mut p = pathway("p1", "alice");
        p.labels.insert(OWNER_LABEL.into(), "bob".into());
        assert_eq!(
            p.rbac_labels().get(OWNER_LABEL).map(String::as_str),
            Some("alice")
        );
    }
}

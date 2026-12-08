//! Explicit, audited fencing for records that predate durable ownership.
use super::{PathwayStore, PATHWAY_PREFIX};
use pw_audit::{events, AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const LEGACY_QUARANTINE_PREFIX: &str = "/pathway_legacy_quarantine/";
pub const LEGACY_QUARANTINE_MARKER: &str = "/pathway_legacy_quarantine_present";

/// Durable evidence for an unowned/legacy record. The original bytes are retained verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyQuarantine {
    pub original_key: String,
    pub original_revision: String,
    pub raw_value: Vec<u8>,
    pub raw_sha256: String,
    pub reason: String,
    pub release: ReleaseRef,
}


impl PathwayStore {
    pub(crate) async fn quarantine_legacy(&self, item: &Item) -> Result<()> {
        self.ensure_bound()?;
        let raw_sha256 = format!("{:x}", Sha256::digest(&item.value));
        let mut scope = Sha256::new();
        scope.update(item.key.as_bytes());
        scope.update([0]);
        scope.update(item.revision.as_bytes());
        scope.update([0]);
        scope.update(&item.value);
        let digest = format!("{:x}", scope.finalize());
        let key = format!("{LEGACY_QUARANTINE_PREFIX}{digest}");
        match self.backend.get(&key).await {
            Ok(existing) => {
                let prior: LegacyQuarantine = serde_json::from_slice(&existing.value)
                    .map_err(|_| Error::access_denied("invalid legacy quarantine evidence"))?;
                let receipt = self.audit.check_release(&prior.release).await?;
                if receipt.committed_revision != existing.revision
                    || prior.original_key != item.key
                    || prior.original_revision != item.revision
                    || prior.raw_value != item.value
                {
                    return Err(Error::access_denied("legacy quarantine evidence mismatch"));
                }
                return Ok(());
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        let original_key = item.key.clone();
        if !original_key.starts_with(PATHWAY_PREFIX) {
            return Err(Error::access_denied("legacy pathway key is invalid"));
        }
        let event = AuditEvent::new(events::PATHWAY_DENIED)
            .for_operation(format!("legacy-fence:{digest}"), "quarantine")
            .with("pathway_key", &original_key)
            .with("original_revision", &item.revision)
            .with("raw_sha256", &raw_sha256);
        let release = event.release_ref();
        let record = LegacyQuarantine {
            original_key: original_key.clone(),
            original_revision: item.revision.clone(),
            raw_value: item.value.clone(),
            raw_sha256,
            reason: "legacy pathway lacks authenticated ownership/allocation evidence".into(),
            release: release.clone(),
        };
        let value = serde_json::to_vec(&record).map_err(Error::internal)?;
        let result = self.audit.commit(
            AuditIntent::new(
                event,
                vec![Condition::Revision { key: original_key, revision: item.revision.clone() }],
                None,
            ),
            Batch {
                operation_id: release.operation_id.clone(),
                checks: vec![],
                writes: vec![
                    Mutation::Put(Item::new(key, value)),
                    Mutation::Put(Item::new(
                        LEGACY_QUARANTINE_MARKER,
                        b"legacy uncertainty".to_vec(),
                    )),
                ],
            },
        ).await;
        match result {
            Ok(_) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl PathwayStore {

    /// Operator-facing uncertainty inventory; never interprets or removes source records.
    pub async fn list_legacy_quarantine(&self) -> Result<Vec<LegacyQuarantine>> {
        self.ensure_bound()?;
        let (start, end) = super::prefix_range(LEGACY_QUARANTINE_PREFIX);
        let items = self.backend.get_range(&start, &end, 0).await?;
        let mut records = Vec::with_capacity(items.len());
        for item in items {
            let record: LegacyQuarantine = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid legacy quarantine evidence"))?;
            let receipt = self.audit.check_release(&record.release).await?;
            if receipt.committed_revision != item.revision {
                return Err(Error::access_denied("legacy quarantine revision is not accepted"));
            }
            records.push(record);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::{BackendLog, Log};
    use pw_backend::{Backend, MemoryBackend};
    use std::sync::Arc;

    #[tokio::test]
    async fn quarantine_preserves_raw_evidence_and_other_cleanup_without_zeroing_capacity() -> Result<()> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend.clone(), audit.clone());
        let healthy = super::super::tests::pathway("healthy", "alice");
        super::super::tests::admit(&store, &healthy).await?;
        let reservation = backend.get("/pathway_reservations/healthy").await?;
        let legacy = backend.put(Item::new("/pathways/unowned", b"{invalid".to_vec())).await?;
        assert_eq!(store.list().await?, vec![healthy.clone()]);
        let evidence = store.list_legacy_quarantine().await?;
        let [quarantine] = evidence.as_slice() else {
            return Err(Error::internal("expected one retained legacy ownership observation"));
        };
        assert_eq!(quarantine.raw_value, legacy.value);
        assert_eq!(quarantine.original_revision, legacy.revision);
        audit.check_release(&quarantine.release).await?;
        assert_eq!(store.list().await?, vec![healthy]);
        assert_eq!(store.list_legacy_quarantine().await?, evidence);
        assert!(matches!(super::super::tests::admit(&store,
            &super::super::tests::pathway("new", "alice")).await, Err(Error::AccessDenied(_))));
        assert_eq!(backend.get(&legacy.key).await?.value, legacy.value);
        assert_eq!(backend.get(&reservation.key).await?.value, reservation.value);
        assert!(matches!(backend.get("/pathway_reservations/new").await, Err(Error::NotFound(_))));
        Ok(())
    }

    #[tokio::test]
    async fn changed_legacy_revision_cannot_publish_a_stale_migration() -> Result<()> {
        let backend = MemoryBackend::new();
        let store = PathwayStore::new(backend.clone(), Arc::new(BackendLog::new(backend.clone())));
        let old = backend.put(Item::new("/pathways/unowned", b"old".to_vec())).await?;
        let current = backend.put(Item::new(old.key.clone(), b"changed".to_vec())).await?;
        assert!(matches!(store.quarantine_legacy(&old).await, Err(Error::AlreadyExists(_))));
        assert!(matches!(backend.get(LEGACY_QUARANTINE_MARKER).await, Err(Error::NotFound(_))));
        assert!(store.list_legacy_quarantine().await?.is_empty());
        store.quarantine_legacy(&current).await?;
        let evidence = store.list_legacy_quarantine().await?;
        let [quarantine] = evidence.as_slice() else {
            return Err(Error::internal("expected current ownership observation"));
        };
        assert_eq!(quarantine.raw_value, current.value);
        assert_eq!(quarantine.original_revision, current.revision);
        Ok(())
    }

    #[tokio::test]
    async fn accepted_metadata_without_allocation_journal_is_unowned_not_ready_capacity() -> Result<()> {
        let backend = MemoryBackend::new();
        let store = PathwayStore::new(backend.clone(), Arc::new(BackendLog::new(backend.clone())));
        let pathway = super::super::tests::pathway("missing-journal", "alice");
        super::super::tests::admit(&store, &pathway).await?;
        let operations = backend.get_range("/pathway_operations/", "/pathway_operations0", 0).await?;
        let [operation] = operations.as_slice() else {
            return Err(Error::internal("expected allocation journal fixture"));
        };
        let original = backend.get(&pathway.key()).await?;
        let reservation = backend.get("/pathway_reservations/missing-journal").await?;
        backend.delete(&operation.key).await?;
        assert!(store.list().await?.is_empty());
        assert!(matches!(store.get(&pathway.id).await, Err(Error::AccessDenied(_))));
        assert_eq!(backend.get(&pathway.key()).await?.value, original.value);
        assert_eq!(backend.get(&reservation.key).await?.value, reservation.value);
        assert!(matches!(super::super::tests::admit(&store,
            &super::super::tests::pathway("new", "alice")).await, Err(Error::AccessDenied(_))));
        Ok(())
    }
}

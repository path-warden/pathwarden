//! Recovery evidence and bounded cleanup scheduling never expire or imply physical absence.
use super::{Pathway, PathwayStore, FORCE_HIDDEN_PREFIX, RECOVERY_QUARANTINE_PREFIX,
    RECOVERY_TOMBSTONE_PREFIX};
use pw_audit::{AuditEvent, AuditIntent};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_identity::HostBinding;
use pw_pathways::{AbsenceProof, InventoryEntry, RecoveryIdentity, RecoveryRequest, RuntimeIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryTombstone {
    pub backend: String,
    pub request: RecoveryRequest,
    pub proof: Option<AbsenceProof>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryQuarantine {
    pub backend: String,
    pub entry: InventoryEntry,
    pub reason: String,
    pub observed_at: SystemTime,
}

#[derive(Clone, Copy)]
pub(crate) enum CleanupQueue { Destroy, Recovery }
impl CleanupQueue {
    fn name(self) -> &'static str {
        match self { Self::Destroy => "destroy", Self::Recovery => "recovery" }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CleanupRetry {
    backend: String,
    identity: RecoveryIdentity,
    previous_host: Option<HostBinding>,
    attempts: u32,
    next_attempt: SystemTime,
    quarantined: bool,
    complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupStatus {
    pub queue: String,
    pub backend: String,
    pub identity: RecoveryIdentity,
    pub previous_host: Option<HostBinding>,
    pub attempts: u32,
    pub next_attempt: SystemTime,
    pub pending: bool,
    pub complete: bool,
    pub quarantined: bool,
    pub status_revision: Option<String>,
    pub reason: Option<String>,
}

pub(crate) struct CleanupClaim {
    item: Item,
    retry: CleanupRetry,
}


fn scoped_key(prefix: &str, backend: &str, identity: &RecoveryIdentity) -> Result<String> {
    let scope = serde_json::to_vec(&(backend, identity)).map_err(Error::internal)?;
    Ok(format!("{prefix}{:x}", Sha256::digest(scope)))
}

fn runtime(pathway: &Pathway) -> RuntimeIdentity {
    RuntimeIdentity { pathway_id: pathway.id.clone(), owner: pathway.owner.clone(),
        generation: pathway.generation.clone() }
}

impl PathwayStore {
    pub(crate) async fn recovery_identity(&self, pathway: &Pathway) -> Result<RecoveryIdentity> {
        let create = self.allocation_operation(pathway).await?;
        let identity = RecoveryIdentity { runtime: runtime(pathway), provision_operation_id: create.id };
        identity.validate()?;
        Ok(identity)
    }
    fn cleanup_key(queue: CleanupQueue, pathway: &Pathway, identity: &RecoveryIdentity) -> Result<String> {
        scoped_key(&format!("/pathway_cleanup_work/{}/", queue.name()), &pathway.backend, identity)
    }

    pub(crate) async fn cleanup_status(
        &self, queue: CleanupQueue, pathway: &Pathway,
    ) -> Result<CleanupStatus> {
        let identity = self.recovery_identity(pathway).await?;
        let key = Self::cleanup_key(queue, pathway, &identity)?;
        let (retry, status_revision) = match self.backend.get(&key).await {
            Ok(item) => (serde_json::from_slice::<CleanupRetry>(&item.value)
                .map_err(|_| Error::access_denied("invalid cleanup retry ownership"))?,
                Some(item.revision)),
            Err(Error::NotFound(_)) => (CleanupRetry {
                backend: pathway.backend.clone(), identity: identity.clone(),
                previous_host: pathway.host_binding.clone(), attempts: 0,
                next_attempt: SystemTime::now(), quarantined: false, complete: false,
            }, None),
            Err(error) => return Err(error),
        };
        if retry.backend != pathway.backend || retry.identity != identity
            || retry.previous_host != pathway.host_binding {
            return Err(Error::access_denied("cleanup retry ownership changed"));
        }
        Ok(CleanupStatus {
            queue: queue.name().to_string(),
            backend: retry.backend, identity: retry.identity,
            previous_host: retry.previous_host, attempts: retry.attempts,
            next_attempt: retry.next_attempt, pending: !retry.complete,
            complete: retry.complete, quarantined: retry.quarantined,
            status_revision,
            reason: retry.quarantined.then(|| "cleanup attempts exhausted".to_string()),
        })
    }

    pub(crate) async fn retry_cleanup(
        &self, queue: CleanupQueue, pathway: &Pathway, expected_revision: &str,
        operation_id: &str, actor: &str, mut checks: Vec<Condition>,
    ) -> Result<CleanupStatus> {
        self.ensure_bound()?;
        if operation_id.is_empty() || actor.is_empty() {
            return Err(Error::bad_parameter("cleanup retry requires operator and operation identity"));
        }
        let identity = self.recovery_identity(pathway).await?;
        let key = Self::cleanup_key(queue, pathway, &identity)?;
        let item = self.backend.get(&key).await?;
        let mut retry: CleanupRetry = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid cleanup retry ownership"))?;
        if item.revision != expected_revision || retry.backend != pathway.backend
            || retry.identity != identity || retry.previous_host != pathway.host_binding {
            return Err(Error::access_denied("cleanup status or ownership changed"));
        }
        if retry.complete || !retry.quarantined {
            return Err(Error::access_denied("cleanup is not pending operator retry"));
        }
        retry.attempts = 0;
        retry.quarantined = false;
        retry.next_attempt = SystemTime::now();
        checks.push(Condition::Revision { key: key.clone(), revision: item.revision });
        let event = AuditEvent::new("pathway.cleanup_retried")
            .for_operation(operation_id, "cleanup.retry")
            .with("user", actor).with("pathway", &pathway.id)
            .with("generation", &pathway.generation).with("queue", queue.name())
            .with("expected_revision", expected_revision);
        self.audit.commit(AuditIntent::new(event, checks, None), Batch {
            operation_id: operation_id.to_string(),
            checks: Vec::new(),
            writes: vec![Mutation::Put(Item::new(key,
                serde_json::to_vec(&retry).map_err(Error::internal)?))],
        }).await?;
        self.cleanup_status(queue, pathway).await
    }


    pub(crate) async fn claim_cleanup(&self, queue: CleanupQueue, pathway: &Pathway,
        now: SystemTime) -> Result<Option<CleanupClaim>>
    {
        let identity = self.recovery_identity(pathway).await?;
        let key = scoped_key(&format!("/pathway_cleanup_work/{}/", queue.name()), &pathway.backend, &identity)?;
        for _ in 0..8 {
            let prior = match self.backend.get(&key).await {
                Ok(item) => Some(item),
                Err(Error::NotFound(_)) => None,
                Err(error) => return Err(error),
            };
            let mut retry = match &prior {
                Some(item) => serde_json::from_slice::<CleanupRetry>(&item.value)
                    .map_err(|_| Error::access_denied("invalid cleanup retry ownership"))?,
                None => CleanupRetry { backend: pathway.backend.clone(), identity: identity.clone(),
                    previous_host: pathway.host_binding.clone(), attempts: 0, next_attempt: now,
                    quarantined: false, complete: false },
            };
            if retry.identity != identity || retry.backend != pathway.backend
                || retry.previous_host != pathway.host_binding {
                return Err(Error::access_denied("cleanup retry ownership changed"));
            }
            if retry.complete || retry.quarantined || retry.next_attempt > now { return Ok(None); }
            if retry.attempts >= 10 { return Err(Error::access_denied("invalid cleanup retry limit")); }
            retry.attempts += 1;
            // A canceled or crashed final attempt remains quarantined. A successful completion
            // clears this flag; no canceled future can silently reset its durable attempt count.
            retry.quarantined = retry.attempts == 10;
            retry.next_attempt = now + Duration::from_secs(30);
            let next = Item::new(key.clone(), serde_json::to_vec(&retry).map_err(Error::internal)?);
            let result = match prior {
                Some(item) => self.backend.compare_and_swap(item, next).await,
                None => self.backend.create(next).await,
            };
            match result {
                Ok(item) => return Ok(Some(CleanupClaim { item, retry })),
                Err(Error::AlreadyExists(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::already_exists("cleanup claim contention"))
    }

    pub(crate) async fn finish_cleanup_claim(&self, mut claim: CleanupClaim, complete: bool,
        now: SystemTime) -> Result<()>
    {
        claim.retry.complete = complete;
        claim.retry.quarantined = !complete && claim.retry.attempts == 10;
        let delay = (1u64 << claim.retry.attempts.saturating_sub(1).min(6)).min(60);
        claim.retry.next_attempt = now + Duration::from_secs(delay);
        let next = Item::new(claim.item.key.clone(), serde_json::to_vec(&claim.retry).map_err(Error::internal)?);
        // Do not overwrite a later owner's claim if this attempt outlived its lease.
        self.backend.compare_and_swap(claim.item, next).await.map(|_| ())
    }

    pub async fn record_recovery_tombstone(&self, tombstone: &RecoveryTombstone) -> Result<()> {
        tombstone.request.validate()?;
        if let Some(proof) = &tombstone.proof { proof.validate_for(&tombstone.request)?; }
        let key = scoped_key(RECOVERY_TOMBSTONE_PREFIX, &tombstone.backend, &tombstone.request.identity)?;
        let value = serde_json::to_vec(tombstone).map_err(Error::internal)?;
        for _ in 0..8 {
            let result = match self.backend.get(&key).await {
                Ok(existing) => {
                    let prior: RecoveryTombstone = serde_json::from_slice(&existing.value)
                        .map_err(|_| Error::access_denied("invalid recovery tombstone"))?;
                    if prior.backend != tombstone.backend || prior.request != tombstone.request {
                        return Err(Error::access_denied("recovery tombstone binding changed"));
                    }
                    if let Some(proof) = &prior.proof {
                        if tombstone.proof.as_ref().is_some_and(|next| next != proof) {
                            return Err(Error::access_denied("recovery proof changed"));
                        }
                        return Ok(());
                    }
                    if existing.value == value { return Ok(()); }
                    self.backend.compare_and_swap(existing, Item::new(key.clone(), value.clone())).await
                }
                Err(Error::NotFound(_)) => self.backend.create(Item::new(key.clone(), value.clone())).await,
                Err(error) => return Err(error),
            };
            match result {
                Ok(_) => return Ok(()),
                Err(Error::AlreadyExists(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::already_exists("recovery tombstone contention"))
    }

    pub(crate) async fn recovery_tombstone(&self, pathway: &Pathway) -> Result<Option<RecoveryTombstone>> {
        let identity = self.recovery_identity(pathway).await?;
        let key = scoped_key(RECOVERY_TOMBSTONE_PREFIX, &pathway.backend, &identity)?;
        match self.backend.get(&key).await {
            Ok(item) => {
                let tombstone: RecoveryTombstone = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid recovery tombstone"))?;
                if tombstone.backend != pathway.backend || tombstone.request.identity != identity
                    || tombstone.request.previous_host != pathway.host_binding {
                    return Err(Error::access_denied("recovery tombstone ownership mismatch"));
                }
                Ok(Some(tombstone))
            }
            Err(Error::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub async fn quarantine_recovery(&self, record: &RecoveryQuarantine) -> Result<()> {
        let scope = serde_json::to_vec(&(&record.backend, &record.entry.resource_id,
            &record.entry.identity, &record.entry.previous_host)).map_err(Error::internal)?;
        let key = format!("{RECOVERY_QUARANTINE_PREFIX}{:x}", Sha256::digest(scope));
        let value = serde_json::to_vec(record).map_err(Error::internal)?;
        for _ in 0..8 {
            let result = match self.backend.get(&key).await {
                Ok(item) => {
                    let prior: RecoveryQuarantine = serde_json::from_slice(&item.value)
                        .map_err(|_| Error::access_denied("invalid recovery quarantine"))?;
                    if prior.entry.state == record.entry.state && prior.reason == record.reason { return Ok(()); }
                    self.backend.compare_and_swap(item, Item::new(key.clone(), value.clone())).await
                }
                Err(Error::NotFound(_)) => self.backend.create(Item::new(key.clone(), value.clone())).await,
                Err(error) => return Err(error),
            };
            match result {
                Ok(_) => return Ok(()),
                Err(Error::AlreadyExists(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::already_exists("recovery quarantine contention"))
    }

    pub(crate) async fn mark_force_hidden(&self, pathway: &Pathway, mut checks: Vec<Condition>) -> Result<()> {
        let (current, revision) = self.get_with_revision(&pathway.id).await?;
        if runtime(&current) != runtime(pathway) || current.backend != pathway.backend {
            return Err(Error::access_denied("force-hide generation changed"));
        }
        if !self.operation(&current.operation_id).await?
            .is_some_and(|operation| operation.kind == super::OperationKind::Delete) {
            return Err(Error::access_denied("force-hide requires durable deletion ownership"));
        }
        checks.push(Condition::Revision { key: current.key(), revision });
        let key = format!("{FORCE_HIDDEN_PREFIX}{}", current.id);
        let identity = runtime(&current);
        match self.backend.get(&key).await {
            Ok(item) => {
                let prior: RuntimeIdentity = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid force-hide ownership"))?;
                if prior != identity { return Err(Error::access_denied("force-hide ownership changed")); }
                self.backend.watermark(&checks).await?;
                return Ok(());
            }
            Err(Error::NotFound(_)) => checks.push(Condition::Absent { key: key.clone() }),
            Err(error) => return Err(error),
        }
        self.backend.conditional_batch(Batch {
            operation_id: format!("force-hide:{}", uuid::Uuid::new_v4()), checks,
            writes: vec![Mutation::Put(Item::new(key, serde_json::to_vec(&identity).map_err(Error::internal)?))],
        }).await?;
        Ok(())
    }

    pub(crate) async fn is_force_hidden(&self, pathway: &Pathway) -> Result<bool> {
        match self.backend.get(&format!("{FORCE_HIDDEN_PREFIX}{}", pathway.id)).await {
            Ok(item) => {
                let prior: RuntimeIdentity = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid force-hide ownership"))?;
                if prior != runtime(pathway) { return Err(Error::access_denied("force-hide ownership mismatch")); }
                Ok(true)
            }
            Err(Error::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_pathways::{AbsenceProof, RecoveryIdentity, RecoveryRequest, RuntimeIdentity};
    use std::sync::Arc;

    fn request() -> RecoveryRequest {
        RecoveryRequest {
            identity: RecoveryIdentity {
                runtime: RuntimeIdentity {
                    pathway_id: "pathway-a".into(),
                    owner: "alice".into(),
                    generation: "generation-a".into(),
                },
                provision_operation_id: "provision-a".into(),
            },
            resource_id: "resource-a".into(),
            previous_host: None,
        }
    }

    fn proof(request: &RecoveryRequest) -> AbsenceProof {
        AbsenceProof {
            request: request.clone(),
            receipt_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        }
    }

    #[tokio::test]
    async fn committed_absence_proof_is_monotonic_and_binding_is_immutable() -> Result<()> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend, audit);
        let request = request();
        let pending = RecoveryTombstone { backend: "mock".into(), request: request.clone(), proof: None };
        store.record_recovery_tombstone(&pending).await?;
        store.record_recovery_tombstone(&RecoveryTombstone {
            backend: "mock".into(), request: request.clone(), proof: Some(proof(&request)),
        }).await?;
        assert!(store.record_recovery_tombstone(&pending).await.is_ok());
        let key = scoped_key(RECOVERY_TOMBSTONE_PREFIX, "mock", &request.identity)?;
        let retained: RecoveryTombstone = serde_json::from_slice(
            &store.backend.get(&key).await?.value,
        ).map_err(Error::internal)?;
        assert_eq!(retained.proof, Some(proof(&request)));
        let mut changed = request.clone();
        changed.resource_id = "resource-b".into();
        assert!(matches!(
            store.record_recovery_tombstone(&RecoveryTombstone { backend: "mock".into(), request: changed, proof: None }).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn cleanup_claims_survive_deletion_replacement_and_exhaustion() -> Result<()> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend.clone(), audit.clone());
        let mut pathway = super::super::tests::pathway("retry", "alice");
        super::super::tests::admit(&store, &pathway).await?;
        let original = store.recovery_identity(&pathway).await?;
        store.begin_delete(&mut pathway, "delete-retry", Vec::new()).await?;
        assert_eq!(pathway.operation_id, "delete-retry");
        assert_eq!(store.recovery_identity(&pathway).await?, original);
        let start = SystemTime::now();
        let (left, right) = tokio::join!(
            store.claim_cleanup(CleanupQueue::Destroy, &pathway, start),
            store.claim_cleanup(CleanupQueue::Destroy, &pathway, start),
        );
        let (left, right) = (left?, right?);
        assert_ne!(left.is_some(), right.is_some());
        let first = left.or(right).ok_or_else(|| Error::internal("missing winning claim"))?;
        assert!(store.claim_cleanup(CleanupQueue::Destroy, &pathway,
            start + Duration::from_secs(29)).await?.is_none());
        let mut now = start + Duration::from_secs(30);
        let second = store.claim_cleanup(CleanupQueue::Destroy, &pathway, now).await?
            .ok_or_else(|| Error::internal("expired claim did not become available"))?;
        assert!(matches!(store.finish_cleanup_claim(first, true, now).await, Err(Error::AlreadyExists(_))));
        store.finish_cleanup_claim(second, false, now).await?;
        assert!(store.claim_cleanup(CleanupQueue::Destroy, &pathway,
            now + Duration::from_secs(1)).await?.is_none());
        now += Duration::from_secs(2);
        for attempt in 3..=9 {
            let claim = store.claim_cleanup(CleanupQueue::Destroy, &pathway, now).await?
                .ok_or_else(|| Error::internal("due cleanup claim missing"))?;
            store.finish_cleanup_claim(claim, false, now).await?;
            let delay = (1u64 << (attempt - 1).min(6)).min(60);
            assert!(store.claim_cleanup(CleanupQueue::Destroy, &pathway,
                now + Duration::from_secs(delay - 1)).await?.is_none());
            now += Duration::from_secs(delay);
        }
        let reopened = PathwayStore::new(backend, audit);
        let final_claim = reopened.claim_cleanup(CleanupQueue::Destroy, &pathway, now).await?
            .ok_or_else(|| Error::internal("final cleanup attempt missing"))?;
        drop(final_claim);
        assert!(reopened.claim_cleanup(CleanupQueue::Destroy, &pathway,
            now + Duration::from_secs(3600)).await?.is_none());
        assert_eq!(reopened.get(&pathway.id).await?.generation, pathway.generation);
        Ok(())
    }
    #[tokio::test]
    async fn operator_retry_requires_current_revision_and_rejects_completed_claim() -> Result<()> {
        let backend = MemoryBackend::new();
        let audit = Arc::new(BackendLog::new(backend.clone()));
        let store = PathwayStore::new(backend, audit);
        let mut pathway = super::super::tests::pathway("operator-retry", "alice");
        super::super::tests::admit(&store, &pathway).await?;
        store.begin_delete(&mut pathway, "delete-operator-retry", Vec::new()).await?;
        let identity = store.recovery_identity(&pathway).await?;
        let key = scoped_key("/pathway_cleanup_work/destroy/", &pathway.backend, &identity)?;
        let retry = CleanupRetry {
            backend: pathway.backend.clone(), identity: identity.clone(),
            previous_host: pathway.host_binding.clone(), attempts: 10,
            next_attempt: SystemTime::now(), quarantined: true, complete: false,
        };
        store.backend.create(Item::new(key, serde_json::to_vec(&retry).map_err(Error::internal)?)).await?;
        let status = store.cleanup_status(CleanupQueue::Destroy, &pathway).await?;
        let revision = status.status_revision.clone().ok_or_else(|| Error::internal("missing status revision"))?;
        let reservation = store.backend.get("/pathway_reservations/operator-retry").await?;
        assert!(store.retry_cleanup(CleanupQueue::Destroy, &pathway, &revision,
            "retry-revoked", "admin",
            vec![Condition::Present { key: "/revoked-operator-authority".into() }]).await.is_err());
        assert_eq!(store.cleanup_status(CleanupQueue::Destroy, &pathway).await?, status);
        let reopened = store.retry_cleanup(CleanupQueue::Destroy, &pathway, &revision,
            "retry-operator", "admin", Vec::new()).await?;
        assert_eq!(reopened.attempts, 0);
        assert_eq!(reopened.identity, identity);
        assert_eq!(store.get(&pathway.id).await?.generation, pathway.generation);
        assert_eq!(store.backend.get(&reservation.key).await?.value, reservation.value);
        assert!(matches!(store.retry_cleanup(CleanupQueue::Destroy, &pathway, &revision,
            "retry-stale", "admin", Vec::new()).await, Err(Error::AccessDenied(_))));
        let claim = store.claim_cleanup(CleanupQueue::Destroy, &pathway, SystemTime::now()).await?
            .ok_or_else(|| Error::internal("reopened cleanup claim missing"))?;
        store.finish_cleanup_claim(claim, true, SystemTime::now()).await?;
        let completed = store.cleanup_status(CleanupQueue::Destroy, &pathway).await?;
        let completed_revision = completed.status_revision
            .ok_or_else(|| Error::internal("missing completed status revision"))?;
        assert!(matches!(
            store.retry_cleanup(CleanupQueue::Destroy, &pathway, &completed_revision,
                "retry-completed", "admin", Vec::new()).await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }
}

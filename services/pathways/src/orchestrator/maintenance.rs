//! Admission, live observation, physical cleanup, and restart recovery have independent workers.
use super::{Orchestrator, Operation, OperationKind, Pathway, Phase, RuntimeOwnerKey};
use crate::record::{CleanupQueue, RecoveryQuarantine, RecoveryTombstone};
use futures::{stream, StreamExt};
use pw_errs::{Error, Result};
use pw_pathways::{ComputeStatus, InventoryEntry, InventoryState, RecoveryRequest, RuntimeRecovery, RuntimeScope};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};

const ITEM_DEADLINE: Duration = Duration::from_secs(30);
const EFFECT_DEADLINE: Duration = Duration::from_secs(15);
const CONCURRENT_ITEMS: usize = 4;

#[derive(Clone, Copy)]
enum Work { Expiry, Locks, Cleanup, Status, Proof }

impl Orchestrator {
    pub(super) async fn prepare_cleanup(&self, pathway: &mut Pathway, preferred: Option<&str>,
        checks: Vec<pw_backend::Condition>) -> Result<Operation>
    {
        let current = self.store.get(&pathway.id).await?;
        if current.generation != pathway.generation || current.owner != pathway.owner
            || current.backend != pathway.backend || current.host_binding != pathway.host_binding {
            return Err(Error::access_denied("cleanup allocation changed"));
        }
        *pathway = current;
        let active = self.store.operation(&pathway.operation_id).await?;
        let operation_id = match active {
            Some(operation) if operation.kind == OperationKind::Delete => operation.id,
            _ => match self.store.pending_cleanup(pathway).await? {
                Some(intent) => intent.operation_id,
                None => preferred.map(str::to_owned)
                    .unwrap_or_else(|| format!("cleanup:{}:{}", pathway.id, pathway.generation)),
            },
        };
        let operation = self.store.begin_delete(pathway, &operation_id, checks).await?;
        if pathway.operation_id != operation.id {
            *pathway = self.store.get(&pathway.id).await?;
            if pathway.operation_id != operation.id || pathway.generation != operation.generation
                || pathway.owner != operation.owner {
                return Err(Error::access_denied("deletion ownership changed during admission"));
            }
        }
        Ok(operation)
    }

    async fn queue_cleanup(&self, pathway: &mut Pathway) -> Result<()> {
        self.store.revoke_runtime_authority(pathway).await?;
        if self.store.pending_cleanup(pathway).await?.is_some() { return Ok(()); }
        if self.store.operation(&pathway.operation_id).await?
            .is_some_and(|operation| operation.kind == OperationKind::Delete) { return Ok(()); }
        if let Some(handle) = &pathway.handle {
            // Stage the deny-only work without rewriting its accepted source record. An audit
            // publication outage cannot hide this durable intent from the cleanup worker.
            let operation = format!("cleanup:{}:{}", pathway.id, pathway.generation);
            self.store.stage_cleanup(pathway, &operation, handle, Vec::new()).await
        } else {
            self.prepare_cleanup(pathway, None, Vec::new()).await.map(|_| ())
        }
    }

    async fn run_pathways(&self, work: Work) -> Result<()> {
        let pathways = self.store.list().await?;
        stream::iter(pathways).map(|mut pathway| async move {
            let result = tokio::time::timeout(ITEM_DEADLINE, async {
                match work {
                    Work::Expiry => {
                        if SystemTime::now() >= pathway.expires_at
                            || matches!(pathway.status, ComputeStatus::Failed | ComputeStatus::Terminating) {
                            self.queue_cleanup(&mut pathway).await?;
                        }
                    }
                    Work::Locks => {
                        if pathway.status == ComputeStatus::Ready
                            && matches!(self.locks.check_guarded(&pathway.owner).await, Err(Error::AccessDenied(_))) {
                            self.queue_cleanup(&mut pathway).await?;
                        }
                    }
                    Work::Cleanup => self.cleanup_pathway(&mut pathway).await?,
                    Work::Status => self.observe_pathway(&mut pathway).await?,
                    Work::Proof => {
                        if let Some(tombstone) = self.store.recovery_tombstone(&pathway).await? {
                            if tombstone.proof.is_some() { self.finish_recovered(&mut pathway, &tombstone).await?; }
                        }
                    }
                }
                Ok::<_, Error>(())
            }).await.map_err(|_| Error::unavailable("Pathway maintenance item deadline elapsed"))
                .and_then(|result| result);
            if let Err(error) = result {
                tracing::warn!(pathway = %pathway.id, %error, "Pathway maintenance item retained");
            }
        }).buffer_unordered(CONCURRENT_ITEMS).for_each(|_| async {}).await;
        Ok(())
    }

    /// Admission-only reaper. No physical effect delays another expiry decision.
    pub async fn reap_once(&self) -> Result<()> { self.run_pathways(Work::Expiry).await }
    /// Revoke and enqueue actively locked owners; an unavailable lock store is not a lock.
    pub async fn enforce_locks_once(&self) -> Result<()> { self.run_pathways(Work::Locks).await }
    pub async fn cleanup_once(&self) -> Result<()> { self.run_pathways(Work::Cleanup).await }
    /// Live status observation does not run inventory or wait for physical destruction.
    pub async fn reconcile_once(&self) -> Result<()> { self.run_pathways(Work::Status).await }

    async fn cleanup_pathway(&self, pathway: &mut Pathway) -> Result<()> {
        let pending = self.store.pending_cleanup(pathway).await?;
        if pending.is_none() && !matches!(pathway.status, ComputeStatus::Failed | ComputeStatus::Terminating) {
            return Ok(());
        }
        let Some(claim) = self.store.claim_cleanup(CleanupQueue::Destroy, pathway, SystemTime::now()).await? else {
            return Ok(());
        };
        let outcome = async {
            if let Some(intent) = pending {
                tokio::time::timeout(EFFECT_DEADLINE, self.backends.get(&pathway.backend)?.destroy(&intent.handle))
                    .await.map_err(|_| Error::unavailable("staged destroy deadline elapsed"))??;
                self.store.acknowledge_staged_cleanup(&intent.operation_id).await?;
            }
            self.teardown(pathway, "background_cleanup", Vec::new()).await
        }.await;
        let scheduled = self.store.finish_cleanup_claim(claim, outcome.is_ok(), SystemTime::now()).await;
        outcome?;
        scheduled
    }

    async fn observe_pathway(&self, pathway: &mut Pathway) -> Result<()> {
        if pathway.status != ComputeStatus::Ready || self.store.pending_cleanup(pathway).await?.is_some() {
            return Ok(());
        }
        let Some(handle) = &pathway.handle else { return Ok(()); };
        let backend = self.backends.get(&pathway.backend)?;
        let operation_id = format!("reconcile-status:{}:{}", pathway.id, uuid::Uuid::new_v4());
        let release = self.release_phase(&operation_id, "status", "pathway.status.authorized",
            RuntimeScope::Status(handle), &[("pathway", pathway.id.clone())], Vec::new()).await?;
        if let ComputeStatus::Failed = tokio::time::timeout(EFFECT_DEADLINE,
            backend.status_released(handle, &release, self.audit.as_ref())).await
            .map_err(|_| Error::unavailable("live status deadline elapsed"))?? {
            self.queue_cleanup(pathway).await?;
        }
        Ok(())
    }

    async fn quarantine_entry(&self, backend: &str, entry: InventoryEntry, reason: &str) -> Result<()> {
        self.store.quarantine_recovery(&RecoveryQuarantine { backend: backend.to_owned(), entry,
            reason: reason.to_owned(), observed_at: SystemTime::now() }).await
    }

    async fn recover_entry(&self, backend: &str, recovery: &dyn RuntimeRecovery, entry: InventoryEntry) -> Result<()> {
        if matches!(entry.state, InventoryState::Quarantined { .. }) || entry.identity.is_none() {
            return self.quarantine_entry(backend, entry, "host ownership remains quarantined").await;
        }
        let identity = entry.identity.as_ref().ok_or_else(|| Error::access_denied("missing recovery identity"))?;
        let request = RecoveryRequest { identity: identity.clone(), resource_id: entry.resource_id.clone(),
            previous_host: entry.previous_host.clone() };
        let mut pathway = match self.store.get(&identity.runtime.pathway_id).await {
            Ok(pathway) => pathway,
            Err(Error::NotFound(_)) => {
                if matches!(entry.state, InventoryState::Absent)
                    && self.store.released_allocation_matches(backend, &request).await? { return Ok(()); }
                return self.quarantine_entry(backend, entry, "inventory has no active source allocation").await;
            }
            Err(error) => return Err(error),
        };
        let expected = match self.store.recovery_identity(&pathway).await {
            Ok(identity) => identity,
            Err(Error::AccessDenied(_) | Error::NotFound(_)) => {
                return self.quarantine_entry(backend, entry, "original source ownership cannot be authenticated").await;
            }
            Err(error) => return Err(error),
        };
        if pathway.backend != backend || expected != request.identity || pathway.host_binding != request.previous_host {
            return self.quarantine_entry(backend, entry, "inventory does not match original source ownership").await;
        }
        // A healthy live resource is not a cleanup request, even on a mixed recovery-only page.
        if matches!(entry.state, InventoryState::Live) { return Ok(()); }
        let candidate = RecoveryTombstone { backend: backend.to_owned(), request, proof: None };
        if let Err(error) = self.store.record_recovery_tombstone(&candidate).await {
            self.quarantine_entry(backend, entry, "conflicting opaque resource ownership").await?;
            return Err(error);
        }
        let tombstone = self.store.recovery_tombstone(&pathway).await?
            .ok_or_else(|| Error::access_denied("recovery ownership disappeared"))?;
        if tombstone.proof.is_some() { return self.finish_recovered(&mut pathway, &tombstone).await; }
        let Some(claim) = self.store.claim_cleanup(CleanupQueue::Recovery, &pathway, SystemTime::now()).await? else {
            return Ok(());
        };
        let outcome = async {
            self.store.revoke_runtime_authority(&pathway).await?;
            self.prepare_cleanup(&mut pathway, None, Vec::new()).await?;
            let proof = tokio::time::timeout(EFFECT_DEADLINE, recovery.recover(&candidate.request)).await
                .map_err(|_| Error::unavailable("physical recovery deadline elapsed"))??;
            proof.validate_for(&candidate.request)?;
            let completed = RecoveryTombstone { proof: Some(proof), ..candidate };
            self.store.record_recovery_tombstone(&completed).await?;
            self.finish_recovered(&mut pathway, &completed).await
        }.await;
        let scheduled = self.store.finish_cleanup_claim(claim, outcome.is_ok(), SystemTime::now()).await;
        outcome?;
        scheduled
    }

    async fn finish_recovered(&self, pathway: &mut Pathway, tombstone: &RecoveryTombstone) -> Result<()> {
        let expected = self.store.recovery_identity(pathway).await?;
        if tombstone.backend != pathway.backend || tombstone.request.identity != expected
            || tombstone.request.previous_host != pathway.host_binding {
            return Err(Error::access_denied("absence proof source ownership changed"));
        }
        tombstone.proof.as_ref().ok_or_else(|| Error::access_denied("absence proof missing"))?
            .validate_for(&tombstone.request)?;
        let mut operation = self.prepare_cleanup(pathway, None, Vec::new()).await?;
        if operation.phase != Phase::DestroyAcknowledged {
            self.store.advance(&mut operation, Phase::DestroyAcknowledged, Some(pathway), Vec::new()).await?;
        }
        self.store.finish_delete(&mut operation, pathway).await?;
        self.owners.remove(&RuntimeOwnerKey { pathway_id: pathway.id.clone(), generation: pathway.generation.clone() });
        Ok(())
    }

    /// One bounded page per configured backend per pass. Failed items cannot reset pagination,
    /// and committed proofs can finish accounting while their former host is disconnected.
    pub async fn recover_once(&self) -> Result<()> {
        self.run_pathways(Work::Proof).await?;
        stream::iter(self.backends.names()).map(|name| async move {
            if let Err(error) = self.recover_backend(&name).await {
                tracing::warn!(backend = %name, %error, "Recovery backend retained");
            }
        }).buffer_unordered(CONCURRENT_ITEMS).for_each(|_| async {}).await;
        Ok(())
    }

    async fn recover_backend(&self, name: &str) -> Result<()> {
        let backend = self.backends.get(name)?;
        let Some(recovery) = backend.recovery() else { return Ok(()); };
        let cursor = self.recovery_cursors.lock().map_err(|_| Error::unavailable("recovery cursor lock poisoned"))?
            .get(name).cloned().flatten();
        let page = match tokio::time::timeout(EFFECT_DEADLINE, recovery.inventory(cursor.as_deref())).await
            .map_err(|_| Error::unavailable("recovery inventory deadline elapsed")).and_then(|result| result) {
            Ok(page) => page,
            Err(error) => {
                self.recovery_cursors.lock().map_err(|_| Error::unavailable("recovery cursor lock poisoned"))?
                    .remove(name);
                return Err(error);
            }
        };
        if page.validate().is_err() || (page.next.is_some() && page.next == cursor) {
            self.recovery_cursors.lock().map_err(|_| Error::unavailable("recovery cursor lock poisoned"))?
                .remove(name);
            return self.quarantine_entry(name, InventoryEntry {
                resource_id: format!("invalid-inventory:{:x}", Sha256::digest(name.as_bytes())),
                identity: None, previous_host: None,
                state: InventoryState::Quarantined { reason: "invalid or nonadvancing backend inventory".into() },
            }, "backend inventory cannot be authenticated").await;
        }
        stream::iter(page.entries).map(|entry| async move {
            let result = tokio::time::timeout(ITEM_DEADLINE, self.recover_entry(name, recovery, entry)).await
                .map_err(|_| Error::unavailable("recovery item deadline elapsed")).and_then(|result| result);
            if let Err(error) = result { tracing::warn!(backend = %name, %error, "Recovery item retained"); }
        }).buffer_unordered(CONCURRENT_ITEMS).for_each(|_| async {}).await;
        self.recovery_cursors.lock().map_err(|_| Error::unavailable("recovery cursor lock poisoned"))?
            .insert(name.to_owned(), page.next);
        Ok(())
    }

    /// Explicit full maintenance pass; supervised operation uses independent workers instead.
    pub async fn maintain_once(&self) -> Result<()> {
        self.reap_once().await?;
        self.enforce_locks_once().await?;
        self.reconcile_once().await?;
        self.recover_once().await?;
        self.cleanup_once().await
    }
}

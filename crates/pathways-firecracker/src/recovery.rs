use crate::FirecrackerBackend;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_pathways::{AbsenceProof, InventoryPage, RecoveryRequest, RuntimeRecovery};

#[async_trait]
impl RuntimeRecovery for FirecrackerBackend {
    async fn inventory(&self, cursor: Option<&str>) -> Result<InventoryPage> {
        if let Some(fence) = &self.fence { fence.check()?; }
        let instances = self.instances.clone();
        let layers = self.layers.clone();
        let cursor = cursor.map(str::to_owned);
        let page = tokio::task::spawn_blocking(move || {
            // Publish new owners and enumerate receipts in one order. Otherwise a
            // newly started allocation can appear orphaned against an older owner snapshot.
            let instances = instances.lock()
                .map_err(|_| Error::unavailable("runtime ownership registry poisoned"))?;
            layers.inventory(cursor.as_deref(), |identity| {
                instances.get(&identity.runtime.pathway_id)
                    .is_some_and(|instance| &instance.identity == identity && instance.lease.is_live())
            })
        }).await.map_err(Error::unavailable)??;
        if let Some(fence) = &self.fence { fence.check()?; }
        Ok(page)
    }

    async fn recover(&self, request: &RecoveryRequest) -> Result<AbsenceProof> {
        self.check_fence()?;
        // HostRpcHandler authenticates the old accepting HostBinding before dispatch.
        // Keep that binding in the proof; physical ownership additionally binds every
        // runtime field and the exact opaque allocation receipt before any stop effect.
        self.layers.validate_recovery(request)?;
        let instance = self.instances.lock()
            .map_err(|_| Error::unavailable("runtime ownership registry poisoned"))?
            .get(&request.identity.runtime.pathway_id)
            .filter(|instance| instance.identity == request.identity).cloned();
        if let Some(instance) = instance {
            match instance.lease.stop().await {
                Ok(()) => self.layers.absence_proof(request),
                Err(error) => self.layers.absence_proof(request).or(Err(error)),
            }
        } else {
            self.layers.recovery_cleanup(request, self.fence()?).await
        }
    }
}

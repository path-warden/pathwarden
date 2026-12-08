//! Restart inventory is not execution authority. Recovery only destroys exactly owned resources.
use crate::RuntimeIdentity;
use async_trait::async_trait;
use pw_errs::{Error, Result};
use pw_identity::HostBinding;
use serde::{Deserialize, Serialize};

pub const INVENTORY_PAGE_SIZE: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryIdentity {
    pub runtime: RuntimeIdentity,
    pub provision_operation_id: String,
}

impl RecoveryIdentity {
    pub fn validate(&self) -> Result<()> {
        self.runtime.validate()?;
        bounded(&self.provision_operation_id, 512)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InventoryState {
    /// A current retained runtime owner is live. Inventory is not authority to stop it.
    Live,
    /// Resources exist without a live retained owner and require reconciliation.
    Present,
    Absent,
    Quarantined { reason: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryEntry {
    /// Opaque receipt identity, never a caller-controlled filesystem path.
    pub resource_id: String,
    /// Unattributed resources have no identity and must remain quarantined.
    pub identity: Option<RecoveryIdentity>,
    /// Original accepting host binding, joined from the durable host journal.
    /// Local physical adapters leave this unset; remote inventory must bind it.
    pub previous_host: Option<HostBinding>,
    pub state: InventoryState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryPage {
    pub entries: Vec<InventoryEntry>,
    pub next: Option<String>,
    /// Recovery-only hosts cannot offer placements or execute positive effects.
    /// This host-wide gate covers the complete ownership domain, not only entries
    /// returned on this page; pagination must never hide an orphan or quarantine.
    pub recovery_required: bool,
}

impl InventoryPage {
    pub fn validate(&self) -> Result<()> {
        if self.entries.len() > INVENTORY_PAGE_SIZE {
            return Err(Error::access_denied("oversized recovery inventory page"));
        }
        if let Some(cursor) = &self.next {
            bounded(cursor, 2048)?;
        }
        for entry in &self.entries {
            bounded(&entry.resource_id, 512)?;
            match &entry.identity {
                Some(identity) => identity.validate()?,
                None if matches!(entry.state, InventoryState::Quarantined { .. }) => {}
                None => return Err(Error::access_denied("unattributed inventory is not quarantined")),
            }
            if let Some(host) = &entry.previous_host {
                host.validate(&host.host_id)?;
            }
            if let InventoryState::Quarantined { reason } = &entry.state {
                bounded(reason, 2048)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryRequest {
    pub identity: RecoveryIdentity,
    pub resource_id: String,
    pub previous_host: Option<HostBinding>,
}

impl RecoveryRequest {
    pub fn validate(&self) -> Result<()> {
        self.identity.validate()?;
        bounded(&self.resource_id, 512)?;
        if let Some(host) = &self.previous_host {
            host.validate(&host.host_id)?;
        }
        Ok(())
    }
}

/// Returned only after process, socket, cgroup, namespace, TAP, private storage and
/// egress absence is established and the exact result has been durably committed.
/// The digest names that retained receipt; it is not a substitute for authenticated transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbsenceProof {
    pub request: RecoveryRequest,
    pub receipt_sha256: String,
}

impl AbsenceProof {
    pub fn validate_for(&self, request: &RecoveryRequest) -> Result<()> {
        request.validate()?;
        if &self.request != request
            || self.receipt_sha256.len() != 64
            || !self.receipt_sha256.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::access_denied("recovery absence proof does not match exact request"));
        }
        Ok(())
    }
}

/// An explicit optional capability: unsupported adapters cannot supply an absence proof.
#[async_trait]
pub trait RuntimeRecovery: Send + Sync {
    async fn inventory(&self, cursor: Option<&str>) -> Result<InventoryPage>;
    /// Deny-only cleanup; never adopts a process as executable or renews runtime authority.
    async fn recover(&self, request: &RecoveryRequest) -> Result<AbsenceProof>;
}

fn bounded(value: &str, maximum: usize) -> Result<()> {
    if value.is_empty() || value.len() > maximum || value.chars().any(char::is_control) {
        return Err(Error::access_denied("invalid recovery identity or cursor"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> RecoveryRequest {
        RecoveryRequest {
            identity: RecoveryIdentity {
                runtime: RuntimeIdentity {
                    pathway_id: "pathway-a".into(),
                    owner: "alice".into(),
                    generation: "runtime-generation-a".into(),
                },
                provision_operation_id: "create-a".into(),
            },
            resource_id: "receipt-a".into(),
            previous_host: Some(HostBinding {
                host_id: "host-a".into(),
                backend: "firecracker".into(),
                labels: Default::default(),
                profile_sha256: "a".repeat(64),
                generation: 1,
                lease_id: "lease-a".into(),
            }),
        }
    }

    #[test]
    fn absence_proof_cannot_cross_ownership_or_host_incarnations() -> Result<()> {
        let expected = request();
        let proof = AbsenceProof {
            request: expected.clone(),
            receipt_sha256: "b".repeat(64),
        };
        proof.validate_for(&expected)?;
        let changes: &[fn(&mut RecoveryRequest)] = &[
            |request| request.identity.runtime.owner = "bob".into(),
            |request| request.identity.runtime.pathway_id = "pathway-b".into(),
            |request| request.identity.runtime.generation = "runtime-generation-b".into(),
            |request| request.identity.provision_operation_id = "create-b".into(),
            |request| request.resource_id = "receipt-b".into(),
            |request| { if let Some(host) = &mut request.previous_host { host.generation += 1; } },
            |request| { if let Some(host) = &mut request.previous_host { host.lease_id = "lease-b".into(); } },
            |request| request.previous_host = None,
        ];
        for change in changes {
            let mut substituted = expected.clone();
            change(&mut substituted);
            assert!(proof.validate_for(&substituted).is_err());
        }
        Ok(())
    }

    #[test]
    fn unattributed_inventory_cannot_claim_owned_or_absent_resources() -> Result<()> {
        let mut page = InventoryPage {
            entries: vec![InventoryEntry {
                resource_id: "orphan-a".into(),
                identity: None,
                previous_host: None,
                state: InventoryState::Quarantined { reason: "missing durable ownership".into() },
            }],
            next: None,
            recovery_required: true,
        };
        page.validate()?;
        page.entries[0].state = InventoryState::Present;
        assert!(page.validate().is_err());
        page.entries[0].state = InventoryState::Absent;
        assert!(page.validate().is_err());
        Ok(())
    }
}

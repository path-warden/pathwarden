//! Admission and resource ownership share one conditional, audit-coupled commit.
//! Journal entries and released reservations never expire: uncertain effects retain ownership.

use super::{Pathway, PathwayStore, RuntimeAuthorityRecord, StoredPathway, RUNTIME_AUTHORITY_PREFIX};
use pw_audit::{events, AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_pathways::{
    host_usage_key, ComputeStatus, PathwaySpec, Placement, ReservationUsage, VmHandle,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

const CLUSTER_USAGE: &str = "/pathway_usage/cluster";

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn operation_key(id: &str) -> String {
    format!("/pathway_operations/{}", digest(id.as_bytes()))
}

fn reservation_key(id: &str) -> String {
    format!("/pathway_reservations/{id}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OperationKind {
    Create,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OperationState {
    Pending,
    Committed,
    Failed,
    CleanupPending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Phase {
    Admitted,
    CredentialsRequested,
    CredentialsAccepted,
    ProvisionRequested,
    ProvisionAccepted,
    StartRequested,
    Started,
    ReadinessRequested,
    Ready,
    DestroyRequested,
    DestroyAcknowledged,
    ResourcesReleased,
    CleanupPending,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    pub id: String,
    pub kind: OperationKind,
    pub owner: String,
    pub pathway_id: String,
    pub generation: String,
    pub request_hash: String,
    pub state: OperationState,
    pub phase: Phase,
    pub attempt: u64,
    pub spec: PathwaySpec,
    pub placement: Placement,
    pub handle: Option<VmHandle>,
    pub provision_requested: bool,
    pub updated_at: SystemTime,
    #[serde(skip)]
    revision: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOperation {
    operation: Operation,
    release: ReleaseRef,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reservation {
    owner: String,
    pathway_id: String,
    generation: String,
    create_operation_id: String,
    usage: ReservationUsage,
    counter_keys: Vec<String>,
    released: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CleanupIntent {
    pub operation_id: String,
    pathway_id: String,
    owner: String,
    generation: String,
    pub handle: VmHandle,
    release: ReleaseRef,
}

fn cleanup_key(operation_id: &str) -> String {
    format!(
        "/pathway_cleanup_operations/{}",
        digest(operation_id.as_bytes())
    )
}

pub(crate) fn cleanup_fence(id: &str) -> String {
    format!("/pathway_cleanup_pending/{id}")
}

pub(crate) struct ReservationRequest<'a> {
    pub pathway: &'a Pathway,
    pub request_hash: &'a str,
    pub spec: &'a PathwaySpec,
    pub placement: &'a Placement,
    pub owner_limit: Option<u32>,
    pub cluster_limit: Option<u32>,
}

pub(crate) enum Admission {
    Created(Operation),
    Existing(Operation),
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value)
        .map_err(|error| Error::internal(format!("Pathway journal encode: {error}")))
}

fn counter_keys(owner: &str, spec: &PathwaySpec, placement: &Placement) -> Result<Vec<String>> {
    Ok(vec![
        format!("/pathway_usage/owner/{}", digest(owner.as_bytes())),
        CLUSTER_USAGE.to_string(),
        host_usage_key(&placement.host_id),
        format!("/pathway_usage/image/{}", digest(&encode(&spec.image)?)),
    ])
}

fn add(current: &ReservationUsage, amount: &ReservationUsage) -> Result<ReservationUsage> {
    let sum = |a: u64, b: u64| {
        a.checked_add(b)
            .ok_or_else(|| Error::unavailable("Pathway reservation capacity overflow"))
    };
    Ok(ReservationUsage {
        pathways: sum(current.pathways, amount.pathways)?,
        vcpus: sum(current.vcpus, amount.vcpus)?,
        memory_mib: sum(current.memory_mib, amount.memory_mib)?,
        disk_mib: sum(current.disk_mib, amount.disk_mib)?,
    })
}

fn subtract(current: &ReservationUsage, amount: &ReservationUsage) -> Result<ReservationUsage> {
    let difference = |a: u64, b: u64| {
        a.checked_sub(b)
            .ok_or_else(|| Error::access_denied("Pathway reservation accounting is inconsistent"))
    };
    Ok(ReservationUsage {
        pathways: difference(current.pathways, amount.pathways)?,
        vcpus: difference(current.vcpus, amount.vcpus)?,
        memory_mib: difference(current.memory_mib, amount.memory_mib)?,
        disk_mib: difference(current.disk_mib, amount.disk_mib)?,
    })
}

impl PathwayStore {
    pub(crate) fn no_cleanup(id: &str) -> Condition {
        Condition::Absent {
            key: cleanup_fence(id),
        }
    }

    async fn cleanup_binding(&self, operation_id: &str) -> Result<Option<CleanupIntent>> {
        match self.backend.get(&cleanup_key(operation_id)).await {
            Ok(item) => serde_json::from_slice(&item.value)
                .map(Some)
                .map_err(|_| Error::access_denied("invalid staged Pathway cleanup ownership")),
            Err(Error::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn pending_cleanup(&self, pathway: &Pathway) -> Result<Option<CleanupIntent>> {
        let item = match self.backend.get(&cleanup_fence(&pathway.id)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let operation_id: String = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway cleanup fence"))?;
        let intent = self
            .cleanup_binding(&operation_id)
            .await?
            .ok_or_else(|| Error::access_denied("Pathway cleanup intent missing"))?;
        if intent.pathway_id != pathway.id
            || intent.owner != pathway.owner
            || intent.generation != pathway.generation
        {
            return Err(Error::access_denied("Pathway cleanup generation mismatch"));
        }
        Ok(Some(intent))
    }

    /// Restrictive cleanup uses the existing staged-audit contract. It commits its ownership and
    /// connection fence before destroy even when publication is down; no success or quota release
    /// is reported until normal journal acceptance and destroy acknowledgement become available.
    pub(crate) async fn stage_cleanup(
        &self,
        pathway: &Pathway,
        operation_id: &str,
        handle: &VmHandle,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        self.ensure_bound()?;
        let (current, revision) = self.get_with_revision(&pathway.id).await?;
        if current.owner != pathway.owner || current.generation != pathway.generation {
            return Err(Error::access_denied(
                "Pathway cleanup no longer owns this generation",
            ));
        }
        if self
            .operation(&current.operation_id)
            .await?
            .is_some_and(|operation| {
                operation.kind == OperationKind::Delete && operation.id != operation_id
            })
        {
            return Err(Error::already_exists(
                "Pathway cleanup already has another durable owner",
            ));
        }
        checks.push(Condition::Revision {
            key: current.key(),
            revision,
        });
        if let Some(intent) = self.cleanup_binding(operation_id).await? {
            if intent.owner != pathway.owner
                || intent.pathway_id != pathway.id
                || intent.generation != pathway.generation
                || intent.handle != *handle
            {
                return Err(Error::access_denied(
                    "Pathway cleanup operation content conflict",
                ));
            }
            self.backend.watermark(&checks).await?;
            return Ok(());
        }
        match self.operation(operation_id).await? {
            Some(operation)
                if operation.kind == OperationKind::Delete
                    && operation.pathway_id == pathway.id
                    && operation.owner == pathway.owner
                    && operation.generation == pathway.generation =>
            {
                checks.push(Condition::Revision {
                    key: operation_key(operation_id),
                    revision: operation.revision,
                });
            }
            Some(_) => {
                return Err(Error::access_denied(
                    "Pathway cleanup operation identity already claimed",
                ))
            }
            None => checks.push(Condition::Absent {
                key: operation_key(operation_id),
            }),
        }
        let event = AuditEvent::new("pathway.cleanup.requested")
            .for_operation(operation_id, "cleanup.requested")
            .with("pathway", &pathway.id)
            .with("owner", &pathway.owner)
            .with("generation", &pathway.generation)
            .with(
                "scope_hash",
                digest(&encode(&(
                    operation_id,
                    &pathway.id,
                    &pathway.owner,
                    &pathway.generation,
                    handle,
                ))?),
            );
        let intent = CleanupIntent {
            operation_id: operation_id.to_string(),
            pathway_id: pathway.id.clone(),
            owner: pathway.owner.clone(),
            generation: pathway.generation.clone(),
            handle: handle.clone(),
            release: event.release_ref(),
        };
        let key = cleanup_key(operation_id);
        let fence = cleanup_fence(&pathway.id);
        checks.extend([
            Condition::Absent { key: key.clone() },
            Condition::Absent { key: fence.clone() },
        ]);
        self.audit
            .stage(
                AuditIntent::new(event, checks, None),
                Batch {
                    operation_id: operation_id.to_string(),
                    checks: Vec::new(),
                    writes: vec![
                        Mutation::Put(Item::new(key, encode(&intent)?)),
                        Mutation::Put(Item::new(fence, encode(&operation_id)?)),
                    ],
                },
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn acknowledge_staged_cleanup(&self, operation_id: &str) -> Result<()> {
        let item = self.backend.get(&cleanup_key(operation_id)).await?;
        let intent: CleanupIntent = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway cleanup acknowledgement"))?;
        let event = AuditEvent::new("pathway.cleanup.destroy_acknowledged")
            .for_operation(operation_id, "cleanup.destroy_acknowledged")
            .with("pathway", &intent.pathway_id)
            .with("owner", &intent.owner)
            .with("generation", &intent.generation);
        self.audit
            .stage(
                AuditIntent::new(
                    event,
                    vec![Condition::Revision {
                        key: item.key,
                        revision: item.revision,
                    }],
                    None,
                ),
                Batch {
                    operation_id: operation_id.to_string(),
                    checks: Vec::new(),
                    writes: vec![Mutation::Put(Item::new(
                        format!("/pathway_cleanup_acks/{}", digest(operation_id.as_bytes())),
                        encode(&intent)?,
                    ))],
                },
            )
            .await?;
        Ok(())
    }

    /// A backend-clock predicate closes source expiry races at the serialized admission commit.
    pub(crate) async fn deadline_condition(&self, deadline: SystemTime) -> Result<Condition> {
        self.ensure_bound()?;
        let key = format!("/pathway_deadlines/{}", uuid::Uuid::new_v4());
        let item = self
            .backend
            .create(Item::new(key, Vec::new()).with_expiry(deadline))
            .await?;
        Ok(Condition::Revision {
            key: item.key,
            revision: item.revision,
        })
    }

    pub(crate) async fn operation(&self, id: &str) -> Result<Option<Operation>> {
        self.ensure_bound()?;
        if id.is_empty() || id.len() > 512 {
            return Err(Error::bad_parameter(
                "Pathway operation identity is required and bounded",
            ));
        }
        let item = match self.backend.get(&operation_key(id)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut stored: StoredOperation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway operation journal"))?;
        let receipt = self.audit.check_release(&stored.release).await?;
        if stored.operation.id != id || receipt.committed_revision != item.revision {
            return Err(Error::access_denied(
                "Pathway operation does not match accepted ownership",
            ));
        }
        stored.operation.revision = item.revision;
        Ok(Some(stored.operation))
    }
    /// Validate the immutable runtime marker together with its reservation and create journal.
    /// Presence alone is not authority: every identity field must agree before a predicate is
    /// handed to a caller.
    pub(crate) async fn validate_runtime_authority(
        &self,
        pathway: &Pathway,
        host_binding: Option<&pw_identity::HostBinding>,
    ) -> Result<Vec<Condition>> {
        if !matches!(pathway.status, ComputeStatus::Pending | ComputeStatus::Provisioning | ComputeStatus::Ready) {
            return Err(Error::access_denied("runtime lifecycle is no longer active"));
        }
        let marker_item = self
            .backend
            .get(&format!("{RUNTIME_AUTHORITY_PREFIX}{}", pathway.id))
            .await?;
        let marker: RuntimeAuthorityRecord = serde_json::from_slice(&marker_item.value)
            .map_err(|_| Error::access_denied("invalid runtime authority marker"))?;
        if marker.pathway_id != pathway.id
            || marker.generation != pathway.generation
            || marker.owner != pathway.owner
            || marker.operation_id != pathway.operation_id
            || marker.host_binding.as_ref() != host_binding
            || marker.expires_at != pathway.expires_at
            || SystemTime::now() >= marker.expires_at
        {
            return Err(Error::access_denied("runtime authority marker content mismatch"));
        }
        let reservation_item = self.backend.get(&reservation_key(&pathway.id)).await?;
        let reservation: Reservation = serde_json::from_slice(&reservation_item.value)
            .map_err(|_| Error::access_denied("invalid Pathway reservation"))?;
        if reservation.released
            || reservation.pathway_id != pathway.id
            || reservation.generation != pathway.generation
            || reservation.owner != pathway.owner
            || reservation.create_operation_id != marker.operation_id
        {
            return Err(Error::access_denied("runtime reservation content mismatch"));
        }
        let operation = self
            .operation(&marker.operation_id)
            .await?
            .ok_or_else(|| Error::access_denied("runtime create operation missing"))?;
        if operation.kind != OperationKind::Create
            || operation.pathway_id != pathway.id
            || operation.generation != pathway.generation
            || operation.owner != pathway.owner
            || operation.placement.host_binding.as_ref() != host_binding
            || !matches!(operation.state, OperationState::Pending | OperationState::Committed)
            || (pathway.status != ComputeStatus::Pending && !operation.provision_requested)
        {
            return Err(Error::access_denied("runtime create operation content mismatch"));
        }
        let mut conditions = vec![
            Condition::Revision { key: marker_item.key, revision: marker_item.revision },
            Condition::Revision { key: reservation_item.key, revision: reservation_item.revision },
            Self::no_cleanup(&pathway.id),
        ];
        if let Some(binding) = host_binding {
            let binding_item = self
                .backend
                .get(&pw_identity::host_binding_key(&binding.host_id))
                .await?;
            let stored: pw_identity::HostBinding = serde_json::from_slice(&binding_item.value)
                .map_err(|_| Error::access_denied("invalid host binding record"))?;
            if stored != *binding {
                return Err(Error::access_denied("host binding record mismatch"));
            }
            let live_key = pw_identity::host_lease_live_key(&binding.host_id, &binding.lease_id);
            self.backend.get(&live_key).await?;
            conditions.push(Condition::Revision {
                key: binding_item.key,
                revision: binding_item.revision,
            });
            conditions.push(Condition::Present { key: live_key });
        }
        Ok(conditions)
    }

    pub(crate) async fn policy_update_conditions(&self, pathway: &Pathway) -> Result<Vec<Condition>> {
        let mut checks = self.validate_runtime_authority(pathway, pathway.host_binding.as_ref()).await?;
        let operation = self.operation(&pathway.operation_id).await?
            .ok_or_else(|| Error::access_denied("runtime create operation missing"))?;
        if operation.phase != Phase::Ready || operation.state != OperationState::Committed || operation.handle != pathway.handle {
            return Err(Error::access_denied("runtime operation has not committed readiness"));
        }
        checks.push(Condition::Revision { key: operation_key(&operation.id), revision: operation.revision });
        Ok(checks)
    }


    /// Fence runtime admission before failure cleanup. Conditional removal is replay-safe.
    pub(crate) async fn revoke_runtime_authority(&self, pathway: &Pathway) -> Result<()> {
        let key = format!("{RUNTIME_AUTHORITY_PREFIX}{}", pathway.id);
        let item = match self.backend.get(&key).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(()),
            Err(error) => return Err(error),
        };
        let marker: RuntimeAuthorityRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid runtime authority marker"))?;
        if marker.pathway_id != pathway.id
            || marker.generation != pathway.generation
            || marker.owner != pathway.owner
            || marker.expires_at != pathway.expires_at
        {
            return Err(Error::access_denied("runtime authority marker ownership mismatch"));
        }
        self.backend
            .conditional_batch(Batch {
                operation_id: format!("runtime-revoke:{}", pathway.id),
                checks: vec![Condition::Revision {
                    key: item.key.clone(),
                    revision: item.revision,
                }],
                writes: vec![Mutation::Delete {
                    key,
                    expected_revision: None,
                }],
            })
            .await?;
        Ok(())
    }

    pub(crate) fn check_operation(
        operation: &Operation,
        owner: &str,
        hash: &str,
        kind: OperationKind,
    ) -> Result<()> {
        if operation.owner != owner || operation.request_hash != hash || operation.kind != kind {
            return Err(Error::access_denied(
                "Pathway operation identity was reused for different content or ownership",
            ));
        }
        Ok(())
    }

    async fn usage(&self, key: &str) -> Result<(ReservationUsage, Condition)> {
        match self.backend.get(key).await {
            Ok(item) => {
                let usage = serde_json::from_slice(&item.value).map_err(|_| {
                    Error::access_denied("invalid durable Pathway reservation usage")
                })?;
                Ok((
                    usage,
                    Condition::Revision {
                        key: key.to_string(),
                        revision: item.revision,
                    },
                ))
            }
            Err(Error::NotFound(_)) => Ok((
                ReservationUsage::default(),
                Condition::Absent {
                    key: key.to_string(),
                },
            )),
            Err(error) => Err(error),
        }
    }

    /// The journal row, append-only entry, metadata and all capacity changes have one receipt.
    async fn commit_operation(
        &self,
        operation: &mut Operation,
        pathway: Option<&Pathway>,
        mut checks: Vec<Condition>,
        mut writes: Vec<Mutation>,
    ) -> Result<()> {
        self.ensure_bound()?;
        let key = operation_key(&operation.id);
        checks.push(if operation.revision.is_empty() {
            Condition::Absent { key: key.clone() }
        } else {
            Condition::Revision {
                key: key.clone(),
                revision: operation.revision.clone(),
            }
        });
        let journal_key = format!(
            "/pathway_journal/{}/{:020}",
            digest(operation.id.as_bytes()),
            operation.attempt
        );
        checks.push(Condition::Absent {
            key: journal_key.clone(),
        });
        // A rejected admission may be retried with fresh predicates. The client operation key,
        // not a prepared audit intent, is the atomic deduplication boundary.
        let phase = format!("journal.{}.{}", operation.attempt, uuid::Uuid::new_v4());
        let event = AuditEvent::new(match operation.state {
            OperationState::Committed if operation.kind == OperationKind::Create => {
                events::PATHWAY_READY
            }
            OperationState::Committed => events::PATHWAY_TERMINATED,
            OperationState::Failed | OperationState::CleanupPending => events::PATHWAY_FAILED,
            OperationState::Pending => events::PATHWAY_CREATED,
        })
        .for_operation(&operation.id, &phase)
        .with("pathway", &operation.pathway_id)
        .with("owner", &operation.owner)
        .with("generation", &operation.generation)
        .with("attempt", operation.attempt.to_string())
        .with("phase", format!("{:?}", operation.phase));
        let release = event.release_ref();
        let stored = encode(&StoredOperation {
            operation: operation.clone(),
            release: release.clone(),
        })?;
        writes.push(Mutation::Put(Item::new(key, stored.clone())));
        writes.push(Mutation::Put(Item::new(journal_key, stored)));
        if let Some(pathway) = pathway {
            writes.push(Mutation::Put(Item::new(
                pathway.key(),
                encode(&StoredPathway { pathway, release })?,
            )));
        }
        let receipt = self
            .audit
            .commit(
                AuditIntent::new(event, checks, None),
                Batch {
                    operation_id: operation.id.clone(),
                    checks: Vec::new(),
                    writes,
                },
            )
            .await?;
        operation.revision = receipt.committed_revision;
        Ok(())
    }

    pub(super) async fn validate_record_ownership(&self, pathway: &Pathway) -> Result<()> {
        let item = self.backend.get(&reservation_key(&pathway.id)).await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::access_denied("Pathway reservation missing"),
                error => error,
            })?;
        let reservation: Reservation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway reservation"))?;
        let create = self.operation(&reservation.create_operation_id).await?
            .ok_or_else(|| Error::access_denied("Pathway allocation journal missing"))?;
        if pathway.owner.is_empty() || pathway.generation.is_empty() || pathway.spec_digest.is_empty()
            || reservation.owner != pathway.owner || reservation.pathway_id != pathway.id
            || reservation.generation != pathway.generation || create.kind != OperationKind::Create
            || create.owner != pathway.owner || create.pathway_id != pathway.id
            || create.generation != pathway.generation
            || create.placement.host_binding != pathway.host_binding
        {
            return Err(Error::access_denied("Pathway allocation ownership mismatch"));
        }
        Ok(())
    }

    pub(crate) async fn admit(
        &self,
        request: ReservationRequest<'_>,
        mut checks: Vec<Condition>,
    ) -> Result<Admission> {
        let p = request.pathway;
        if self.cleanup_binding(&p.operation_id).await?.is_some() {
            return Err(Error::access_denied(
                "Pathway operation identity belongs to staged cleanup",
            ));
        }
        if let Some(existing) = self.operation(&p.operation_id).await? {
            Self::check_operation(
                &existing,
                &p.owner,
                request.request_hash,
                OperationKind::Create,
            )?;
            return Ok(Admission::Existing(existing));
        }
        // Migration must run even when old counters exist. Its durable blocker also participates
        // in the admission transaction, so a concurrent migration cannot race this observation.
        let existing_records = self.list().await?;
        match self.backend.get(super::LEGACY_QUARANTINE_MARKER).await {
            Ok(_) => return Err(Error::access_denied("legacy Pathways require explicit ownership migration")),
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        checks.push(Condition::Absent { key: super::LEGACY_QUARANTINE_MARKER.into() });
        if p.status != pw_pathways::ComputeStatus::Pending
            || p.handle.is_some()
            || p.connect.is_some()
        {
            return Err(Error::bad_parameter(
                "Pathway admission must reserve a pending allocation before runtime effects",
            ));
        }
        if request.spec.identity.is_some() {
            return Err(Error::bad_parameter(
                "credentials cannot be persisted in an admission request",
            ));
        }
        let usage = ReservationUsage {
            pathways: 1,
            vcpus: u64::from(request.spec.vcpus),
            memory_mib: u64::from(request.spec.mem_mib),
            disk_mib: u64::from(request.spec.disk_mib),
        };
        let keys = counter_keys(&p.owner, request.spec, request.placement)?;
        let limits = [
            request.owner_limit,
            request.cluster_limit,
            (request.placement.capacity != 0).then_some(request.placement.capacity),
            None,
        ];
        let mut writes = Vec::with_capacity(5);
        for (index, key) in keys.iter().enumerate() {
            let (current, condition) = self.usage(key).await?;
            if key == CLUSTER_USAGE
                && matches!(condition, Condition::Absent { .. })
                && !existing_records.is_empty()
            {
                return Err(Error::access_denied(
                    "existing Pathways require explicit reservation migration",
                ));
            }
            if limits[index].is_some_and(|limit| current.pathways >= u64::from(limit)) {
                return Err(if index == 0 {
                    Error::access_denied("per-owner Pathway quota reached")
                } else {
                    Error::unavailable("Pathway cluster or host capacity reached")
                });
            }
            checks.push(condition);
            writes.push(Mutation::Put(Item::new(
                key.clone(),
                encode(&add(&current, &usage)?)?,
            )));
        }
        checks.extend(request.placement.checks.clone());
        checks.push(Condition::Absent { key: p.key() });
        let reservation = Reservation {
            owner: p.owner.clone(),
            pathway_id: p.id.clone(),
            generation: p.generation.clone(),
            create_operation_id: p.operation_id.clone(),
            usage,
            counter_keys: keys,
            released: false,
        };
        let reservation_key = reservation_key(&p.id);
        checks.push(Condition::Absent {
            key: reservation_key.clone(),
        });
        writes.push(Mutation::Put(Item::new(
            reservation_key,
            encode(&reservation)?,
        )));
        let authority = RuntimeAuthorityRecord {
            pathway_id: p.id.clone(),
            generation: p.generation.clone(),
            owner: p.owner.clone(),
            operation_id: p.operation_id.clone(),
            host_binding: request.placement.host_binding.clone(),
            expires_at: p.expires_at,
        };
        let authority_key = format!("{RUNTIME_AUTHORITY_PREFIX}{}", p.id);
        checks.push(Condition::Absent {
            key: authority_key.clone(),
        });
        writes.push(Mutation::Put(Item::new(
            authority_key,
            encode(&authority)?,
        )));
        let mut operation = Operation {
            id: p.operation_id.clone(),
            kind: OperationKind::Create,
            owner: p.owner.clone(),
            pathway_id: p.id.clone(),
            generation: p.generation.clone(),
            request_hash: request.request_hash.to_string(),
            state: OperationState::Pending,
            phase: Phase::Admitted,
            attempt: 0,
            spec: request.spec.clone(),
            placement: request.placement.clone(),
            handle: None,
            provision_requested: false,
            updated_at: SystemTime::now(),
            revision: String::new(),
        };
        match self
            .commit_operation(&mut operation, Some(p), checks, writes)
            .await
        {
            Ok(()) => Ok(Admission::Created(operation)),
            Err(error) => {
                if let Some(existing) = self.operation(&p.operation_id).await? {
                    Self::check_operation(
                        &existing,
                        &p.owner,
                        request.request_hash,
                        OperationKind::Create,
                    )?;
                    Ok(Admission::Existing(existing))
                } else {
                    Err(error)
                }
            }
        }
    }

    /// Intent transitions require the active generation. Outcome-only writes preserve handles
    /// even when deletion or revocation superseded the actor while its external call was running.
    pub(crate) async fn advance(
        &self,
        operation: &mut Operation,
        phase: Phase,
        pathway: Option<&Pathway>,
        mut checks: Vec<Condition>,
    ) -> Result<()> {
        let mut next = operation.clone();
        next.attempt = next
            .attempt
            .checked_add(1)
            .ok_or_else(|| Error::internal("Pathway journal exhausted"))?;
        next.phase = phase;
        next.provision_requested |= phase == Phase::ProvisionRequested;
        next.updated_at = SystemTime::now();
        next.state = match phase {
            Phase::Ready | Phase::ResourcesReleased => OperationState::Committed,
            Phase::Failed => OperationState::Failed,
            Phase::CleanupPending => OperationState::CleanupPending,
            _ => next.state,
        };
        if let Some(pathway) = pathway {
            if operation.kind == OperationKind::Create {
                checks.push(Self::no_cleanup(&pathway.id));
            }
            let (current, revision) = self.get_with_revision(&pathway.id).await?;
            if current.operation_id != operation.id
                || current.generation != operation.generation
                || current.owner != operation.owner
            {
                return Err(Error::access_denied(
                    "Pathway operation has been superseded",
                ));
            }
            checks.push(Condition::Revision {
                key: current.key(),
                revision,
            });
        }
        let mut writes = Vec::new();
        if matches!(next.state, OperationState::Failed | OperationState::CleanupPending) {
            let key = format!("{RUNTIME_AUTHORITY_PREFIX}{}", next.pathway_id);
            match self.backend.get(&key).await {
                Ok(item) => {
                    let marker: RuntimeAuthorityRecord = serde_json::from_slice(&item.value)
                        .map_err(|_| Error::access_denied("invalid runtime authority marker"))?;
                    if marker.generation != next.generation || marker.owner != next.owner || marker.pathway_id != next.pathway_id {
                        return Err(Error::access_denied("terminal operation does not own runtime marker"));
                    }
                    checks.push(Condition::Revision { key: key.clone(), revision: item.revision });
                    writes.push(Mutation::Delete { key, expected_revision: None });
                }
                Err(Error::NotFound(_)) => checks.push(Condition::Absent { key }),
                Err(error) => return Err(error),
            }
        }
        self.commit_operation(&mut next, pathway, checks, writes).await?;
        *operation = next;
        Ok(())
    }

    pub(crate) async fn begin_delete(
        &self,
        pathway: &mut Pathway,
        operation_id: &str,
        mut checks: Vec<Condition>,
    ) -> Result<Operation> {
        let hash = digest(pathway.id.as_bytes());
        if let Some(intent) = self.cleanup_binding(operation_id).await? {
            if intent.pathway_id != pathway.id
                || intent.owner != pathway.owner
                || intent.generation != pathway.generation
            {
                return Err(Error::access_denied(
                    "Pathway cleanup operation content conflict",
                ));
            }
            self.audit.accept(&intent.release).await?;
            match self
                .backend
                .get(&format!(
                    "/pathway_cleanup_acks/{}",
                    digest(operation_id.as_bytes())
                ))
                .await
            {
                Ok(_) => {
                    self.audit
                        .accept(&ReleaseRef {
                            operation_id: operation_id.to_string(),
                            phase: "cleanup.destroy_acknowledged".into(),
                        })
                        .await?;
                }
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            }
        }
        if let Some(operation) = self.operation(operation_id).await? {
            Self::check_operation(&operation, &pathway.owner, &hash, OperationKind::Delete)?;
            return Ok(operation);
        }
        let (current, revision) = self.get_with_revision(&pathway.id).await?;
        if current.generation != pathway.generation || current.owner != pathway.owner {
            return Err(Error::access_denied(
                "Pathway generation changed before deletion",
            ));
        }
        if self
            .operation(&current.operation_id)
            .await?
            .is_some_and(|operation| operation.kind == OperationKind::Delete)
        {
            return Err(Error::unavailable(
                "Pathway deletion already has a durable owner",
            ));
        }
        let reservation_item = self.backend.get(&reservation_key(&pathway.id)).await?;
        let reservation: Reservation = serde_json::from_slice(&reservation_item.value)
            .map_err(|_| Error::access_denied("invalid Pathway reservation"))?;
        let create = self
            .operation(&reservation.create_operation_id)
            .await?
            .ok_or_else(|| Error::access_denied("Pathway allocation ownership missing"))?;
        if reservation.released
            || reservation.pathway_id != current.id
            || reservation.generation != current.generation
            || reservation.owner != current.owner
            || create.kind != OperationKind::Create
            || create.pathway_id != current.id
            || create.generation != current.generation
            || create.owner != current.owner
            || create.placement.host_binding.as_ref() != current.host_binding.as_ref()
        {
            return Err(Error::access_denied(
                "Pathway reservation ownership changed",
            ));
        }
        let marker_key = format!("{RUNTIME_AUTHORITY_PREFIX}{}", pathway.id);
        let mut writes = Vec::new();
        match self.backend.get(&marker_key).await {
            Ok(item) => {
                let marker: RuntimeAuthorityRecord = serde_json::from_slice(&item.value)
                    .map_err(|_| Error::access_denied("invalid runtime authority marker"))?;
                if marker.pathway_id != pathway.id
                    || marker.generation != current.generation
                    || marker.owner != current.owner
                    || marker.operation_id != create.id
                    || marker.host_binding.as_ref() != current.host_binding.as_ref()
                {
                    return Err(Error::access_denied("runtime authority marker ownership mismatch"));
                }
                checks.push(Condition::Revision { key: marker_key.clone(), revision: item.revision });
                writes.push(Mutation::Delete { key: marker_key, expected_revision: None });
            }
            // Failed provisioning may already have atomically revoked the marker.
            // Absence is a fence, not evidence that physical cleanup completed.
            Err(Error::NotFound(_)) => checks.push(Condition::Absent { key: marker_key }),
            Err(error) => return Err(error),
        }
        checks.extend([
            Condition::Revision { key: current.key(), revision },
            Condition::Revision {
                key: operation_key(&create.id),
                revision: create.revision.clone(),
            },
            Condition::Revision {
                key: reservation_item.key,
                revision: reservation_item.revision,
            },
        ]);
        let mut next_pathway = current;
        next_pathway.operation_id = operation_id.to_string();
        next_pathway.status = ComputeStatus::Terminating;
        next_pathway.handle = create.handle.clone().or(next_pathway.handle);
        let mut operation = Operation {
            id: operation_id.to_string(),
            kind: OperationKind::Delete,
            owner: pathway.owner.clone(),
            pathway_id: pathway.id.clone(),
            generation: pathway.generation.clone(),
            request_hash: hash,
            state: OperationState::Pending,
            phase: Phase::Admitted,
            attempt: 0,
            spec: create.spec,
            placement: create.placement,
            handle: next_pathway.handle.clone(),
            provision_requested: create.provision_requested,
            updated_at: SystemTime::now(),
            revision: String::new(),
        };
        self.commit_operation(
            &mut operation,
            Some(&next_pathway),
            checks,
            writes,
        )
            .await?;
        *pathway = next_pathway;
        Ok(operation)
    }

    /// Historical absent inventory is expected after an acknowledged source deletion.
    /// An absent source record alone is never sufficient to classify it as released.
    pub(crate) async fn released_allocation_matches(
        &self, backend: &str, request: &pw_pathways::RecoveryRequest,
    ) -> Result<bool> {
        let identity = &request.identity;
        let item = match self.backend.get(&reservation_key(&identity.runtime.pathway_id)).await {
            Ok(item) => item,
            Err(Error::NotFound(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let reservation: Reservation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid historical Pathway reservation"))?;
        let Some(create) = self.operation(&reservation.create_operation_id).await? else { return Ok(false); };
        Ok(reservation.released
            && reservation.pathway_id == identity.runtime.pathway_id
            && reservation.owner == identity.runtime.owner
            && reservation.generation == identity.runtime.generation
            && reservation.create_operation_id == identity.provision_operation_id
            && create.kind == OperationKind::Create
            && create.pathway_id == identity.runtime.pathway_id
            && create.owner == identity.runtime.owner
            && create.generation == identity.runtime.generation
            && create.spec.backend == backend
            && create.placement.host_binding == request.previous_host)
    }

    /// Resolve the original immutable allocation, not the mutable current delete operation ID.
    pub(crate) async fn allocation_operation(&self, pathway: &Pathway) -> Result<Operation> {
        let item = self.backend.get(&reservation_key(&pathway.id)).await?;
        let reservation: Reservation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway reservation"))?;
        let create = self
            .operation(&reservation.create_operation_id)
            .await?
            .ok_or_else(|| Error::access_denied("Pathway allocation journal missing"))?;
        if reservation.released
            || reservation.pathway_id != pathway.id
            || reservation.owner != pathway.owner
            || reservation.generation != pathway.generation
            || create.kind != OperationKind::Create
            || create.pathway_id != pathway.id
            || create.generation != pathway.generation
            || create.owner != pathway.owner
            || create.spec.backend != pathway.backend
            || create.placement.host_binding != pathway.host_binding
        {
            return Err(Error::access_denied("Pathway allocation ownership mismatch"));
        }
        Ok(create)
    }

    /// No-handle is not absence: a recorded provision dispatch may have lost its response.
    pub(crate) async fn allocation_handle(&self, pathway: &Pathway) -> Result<Option<VmHandle>> {
        let create = self.allocation_operation(pathway).await?;
        let staged_handle = self
            .pending_cleanup(pathway)
            .await?
            .map(|intent| intent.handle);
        match create
            .handle
            .or_else(|| pathway.handle.clone())
            .or(staged_handle)
        {
            Some(handle) => Ok(Some(handle)),
            None if create.provision_requested => Err(Error::unavailable(
                "Pathway provision outcome is pending reconciliation; reservation retained",
            )),
            None => Ok(None),
        }
    }

    /// Called only after a positive destroy acknowledgement, or fenced proof that no provision
    /// intent existed. Releasing accounting and deleting metadata is one exactly-once commit.
    pub(crate) async fn finish_delete(
        &self,
        operation: &mut Operation,
        pathway: &Pathway,
    ) -> Result<()> {
        if operation.phase != Phase::DestroyAcknowledged {
            return Err(Error::access_denied(
                "Pathway destroy acknowledgement is required",
            ));
        }
        let (current, revision) = self.get_with_revision(&pathway.id).await?;
        if current.operation_id != operation.id
            || current.generation != operation.generation
            || current.owner != operation.owner
        {
            return Err(Error::access_denied("Pathway deletion ownership changed"));
        }
        let item = self.backend.get(&reservation_key(&pathway.id)).await?;
        let mut reservation: Reservation = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid Pathway reservation"))?;
        if reservation.released
            || reservation.generation != current.generation
            || reservation.owner != current.owner
        {
            return Err(Error::access_denied(
                "Pathway reservation is not held by this generation",
            ));
        }
        let mut checks = vec![
            Condition::Revision {
                key: current.key(),
                revision: revision.clone(),
            },
            Condition::Revision {
                key: item.key.clone(),
                revision: item.revision,
            },
            Condition::Absent {
                key: format!("{RUNTIME_AUTHORITY_PREFIX}{}", pathway.id),
            },
        ];
        let mut writes = Vec::new();
        for key in &reservation.counter_keys {
            let (usage, condition) = self.usage(key).await?;
            checks.push(condition);
            writes.push(Mutation::Put(Item::new(
                key.clone(),
                encode(&subtract(&usage, &reservation.usage)?)?,
            )));
        }
        reservation.released = true;
        writes.push(Mutation::Put(Item::new(item.key, encode(&reservation)?)));
        writes.push(Mutation::Delete {
            key: current.key(),
            expected_revision: Some(revision),
        });
        let mut next = operation.clone();
        next.attempt = next
            .attempt
            .checked_add(1)
            .ok_or_else(|| Error::internal("Pathway journal exhausted"))?;
        next.phase = Phase::ResourcesReleased;
        next.state = OperationState::Committed;
        next.updated_at = SystemTime::now();
        match self.backend.get(&cleanup_fence(&pathway.id)).await {
            Ok(fence) => {
                checks.push(Condition::Revision {
                    key: fence.key.clone(),
                    revision: fence.revision.clone(),
                });
                writes.push(Mutation::Delete {
                    key: fence.key,
                    expected_revision: Some(fence.revision),
                });
            }
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        self.commit_operation(&mut next, None, checks, writes)
            .await?;
        *operation = next;
        Ok(())
    }
}

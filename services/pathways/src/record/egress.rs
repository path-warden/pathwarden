//! Policy publication revokes old grants; a separate journal records joined host cutover.
use super::{Pathway, PathwayStore};
use pw_adminops::relays::{RelayDef, MAX_EGRESS_RELAY_DEFINITIONS, RELAY_CATALOG_GENERATION_KEY, RELAY_DEF_PREFIX};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_pathways::{ComputeStatus, EgressPolicy, EgressPolicySnapshot, EgressStatus};
use pw_pathways_egress::{CanonicalHost, DestinationPolicy};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::SystemTime};

const POLICY_PREFIX: &str = "/pathway_egress_policy/";
const UPDATE_PREFIX: &str = "/pathway_egress_updates/";
const PENDING_PREFIX: &str = "/pathway_egress_pending/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicyRecord {
    pub pathway_id: String,
    pub generation: String,
    pub owner: String,
    pub revision: String,
    pub policy: EgressPolicy,
    pub internal_apps: BTreeMap<String, String>,
    pub catalog_revision: Option<String>,
    pub updated_at: SystemTime,
}

impl EgressPolicyRecord {
    pub(crate) fn key(&self) -> String { format!("{POLICY_PREFIX}{}", self.pathway_id) }

    pub(crate) fn conditions(&self, revision: String) -> Vec<Condition> {
        vec![Condition::Revision { key: self.key(), revision }, catalog_condition(&self.catalog_revision)]
    }

    pub(crate) fn into_snapshot(self) -> EgressPolicySnapshot {
        EgressPolicySnapshot { revision: self.revision, policy: self.policy, internal_apps: self.internal_apps }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Released<T, R = ReleaseRef> { record: T, release: R }

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRecord {
    operation_id: String,
    pathway_id: String,
    generation: String,
    actor: String,
    request_hash: String,
    expected_revision: String,
    revision: String,
    acknowledged: Option<EgressStatus>,
}

pub(crate) struct PolicyUpdate {
    record: UpdateRecord,
    revision: String,
}
impl PolicyUpdate {
    pub(crate) fn take_acknowledgement(&mut self) -> Option<EgressStatus> {
        self.record.acknowledged.take()
    }
}

pub(crate) struct PendingPolicyUpdate {
    pub snapshot: EgressPolicySnapshot,
    pub expected_revision: String,
    pub conditions: Vec<Condition>,
    record: UpdateRecord,
}

fn digest(value: &impl Serialize) -> Result<String> {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value).map_err(Error::internal)?;
    Ok(format!("{:x}", writer.0.finalize()))
}

fn update_key(operation_id: &str) -> String {
    format!("{UPDATE_PREFIX}{:x}", Sha256::digest(operation_id.as_bytes()))
}

fn pending_key(pathway_id: &str) -> String { format!("{PENDING_PREFIX}{pathway_id}") }

fn catalog_condition(revision: &Option<String>) -> Condition {
    match revision {
        Some(revision) => Condition::Revision { key: RELAY_CATALOG_GENERATION_KEY.into(), revision: revision.clone() },
        None => Condition::Absent { key: RELAY_CATALOG_GENERATION_KEY.into() },
    }
}

fn released_item(key: String, record: &impl Serialize, release: &ReleaseRef) -> Result<Mutation> {
    let bytes = serde_json::to_vec(&Released { record, release }).map_err(Error::internal)?;
    Ok(Mutation::Put(Item::new(key, bytes)))
}

impl PathwayStore {
    async fn released_egress<T: DeserializeOwned>(&self, key: &str) -> Result<(T, String)> {
        self.ensure_bound()?;
        let item = self.backend.get(key).await?;
        let stored: Released<T> = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid egress acceptance envelope"))?;
        let receipt = self.audit.check_release(&stored.release).await?;
        if receipt.committed_revision != item.revision {
            return Err(Error::access_denied("egress revision differs from accepted evidence"));
        }
        Ok((stored.record, item.revision))
    }

    async fn catalog_snapshot(&self) -> Result<(BTreeMap<String, String>, Option<String>)> {
        let revision = match self.backend.get(RELAY_CATALOG_GENERATION_KEY).await {
            Ok(item) => Some(item.revision),
            Err(Error::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        let definitions = self.backend.get_range(RELAY_DEF_PREFIX, "/relay_defs0", MAX_EGRESS_RELAY_DEFINITIONS + 1).await?;
        if definitions.len() > MAX_EGRESS_RELAY_DEFINITIONS || (revision.is_none() && !definitions.is_empty()) {
            return Err(Error::access_denied("unversioned or oversized relay catalog"));
        }
        let mut apps = BTreeMap::new();
        for item in definitions {
            let definition: RelayDef = serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid relay catalog definition"))?;
            if item.key != format!("{RELAY_DEF_PREFIX}{}", definition.node_name) {
                return Err(Error::access_denied("relay catalog identity mismatch"));
            }
            for app in definition.apps {
                if app.name.trim().is_empty() || app.name.len() > 1024 || app.name.chars().any(char::is_control) {
                    return Err(Error::access_denied("invalid relay application identity"));
                }
                let name_alias = match CanonicalHost::parse(&app.name) {
                    Ok(CanonicalHost::Name(host)) => Some(host.to_string()),
                    _ => None,
                };
                let cluster_alias = match app.cluster_hostname {
                    Some(host) => match CanonicalHost::parse(&host)? {
                        CanonicalHost::Name(host) => Some(host.to_string()),
                        _ => return Err(Error::access_denied("relay application hostname must be DNS")),
                    },
                    None => None,
                };
                for alias in name_alias.into_iter().chain(cluster_alias) {
                    if alias.len() > 253 { return Err(Error::access_denied("relay hostname exceeds wire bound")); }
                    if let Some(previous) = apps.insert(alias, app.name.clone()) {
                        if previous != app.name { return Err(Error::access_denied("ambiguous relay application hostname")); }
                    }
                    if apps.len() > EgressPolicySnapshot::MAX_INTERNAL_APPS { return Err(Error::access_denied("egress catalog alias capacity exceeded")); }
                }
            }
        }
        Ok((apps, revision))
    }

    async fn policy_record(&self, pathway: &Pathway, policy: EgressPolicy, operation_id: &str) -> Result<EgressPolicyRecord> {
        let (internal_apps, catalog_revision) = self.catalog_snapshot().await?;
        DestinationPolicy::compile(&policy, &internal_apps)?;
        // Include the operation and catalog revision: neither policy ABA nor a catalog-only
        // refresh may reuse a grant's revision.
        let revision = digest(&(&pathway.id, &pathway.generation, operation_id, &policy, &internal_apps, &catalog_revision))?;
        let snapshot = EgressPolicySnapshot { revision, policy, internal_apps };
        snapshot.validate()?;
        let EgressPolicySnapshot { revision, policy, internal_apps } = snapshot;
        Ok(EgressPolicyRecord {
            pathway_id: pathway.id.clone(), generation: pathway.generation.clone(), owner: pathway.owner.clone(),
            revision, policy, internal_apps, catalog_revision, updated_at: SystemTime::now(),
        })
    }

    pub async fn egress_policy(&self, pathway_id: &str) -> Result<(EgressPolicyRecord, String)> {
        let (record, revision): (EgressPolicyRecord, _) = self.released_egress(&format!("{POLICY_PREFIX}{pathway_id}")).await?;
        if record.pathway_id != pathway_id || record.revision.is_empty() {
            return Err(Error::access_denied("egress policy identity mismatch"));
        }
        Ok((record, revision))
    }

    pub async fn ensure_egress_policy(&self, pathway: &Pathway, policy: EgressPolicy) -> Result<EgressPolicyRecord> {
        self.ensure_bound()?;
        match self.egress_policy(&pathway.id).await {
            Ok((record, _)) if record.generation == pathway.generation && record.owner == pathway.owner && record.policy == policy => return Ok(record),
            Ok(_) => return Err(Error::access_denied("initial policy belongs to another admission")),
            Err(Error::NotFound(_)) => {},
            Err(error) => return Err(error),
        }
        let record = self.policy_record(pathway, policy, &pathway.operation_id).await?;
        let mut checks = self.validate_runtime_authority(pathway, pathway.host_binding.as_ref()).await?;
        checks.extend([Condition::Absent { key: record.key() }, catalog_condition(&record.catalog_revision)]);
        let release = ReleaseRef { operation_id: pathway.operation_id.clone(), phase: "egress.initial".into() };
        self.audit.commit(
            AuditIntent::new(AuditEvent::new("pathway.egress_policy.initialized").for_operation(&release.operation_id, &release.phase), checks, Some(pathway.expires_at)),
            Batch { operation_id: release.operation_id.clone(), checks: Vec::new(), writes: vec![released_item(record.key(), &record, &release)?] },
        ).await?;
        Ok(record)
    }

    async fn policy_update_replay(&self, operation_id: &str, request_hash: &str, checks: &[Condition]) -> Result<Option<PolicyUpdate>> {
        let (record, revision): (UpdateRecord, _) = match self.released_egress(&update_key(operation_id)).await {
            Ok(value) => value,
            Err(Error::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        if record.operation_id != operation_id || record.request_hash != request_hash {
            return Err(Error::access_denied("egress operation ID reused for different intent"));
        }
        self.watermark(checks).await?;
        Ok(Some(PolicyUpdate { record, revision }))
    }

    pub(crate) async fn prepare_egress_delivery(&self, update: PolicyUpdate) -> Result<PendingPolicyUpdate> {
        let PolicyUpdate { record, revision } = update;
        if record.acknowledged.is_some() {
            return Err(Error::access_denied("egress operation already acknowledged"));
        }
        let operation_id = &record.operation_id;
        let (policy, policy_revision) = self.egress_policy(&record.pathway_id).await?;
        let pending = self.backend.get(&pending_key(&record.pathway_id)).await?;
        if policy.revision != record.revision || policy.generation != record.generation || pending.value != operation_id.as_bytes() {
            return Err(Error::access_denied("pending egress operation lost its policy fence"));
        }
        let mut conditions = policy.conditions(policy_revision);
        conditions.extend([
            Condition::Revision { key: update_key(operation_id), revision },
            Condition::Revision { key: pending.key, revision: pending.revision },
        ]);
        Ok(PendingPolicyUpdate {
            snapshot: policy.into_snapshot(), expected_revision: record.expected_revision.clone(), conditions, record,
        })
    }

    pub(crate) async fn begin_egress_update(
        &self, pathway: &Pathway, actor: &str, expected_revision: &str,
        policy: EgressPolicy, operation_id: &str, mut checks: Vec<Condition>,
    ) -> Result<PolicyUpdate> {
        self.ensure_bound()?;
        if operation_id.is_empty() || operation_id.len() > 512 || operation_id.chars().any(char::is_control) {
            return Err(Error::bad_parameter("invalid egress operation ID"));
        }
        let (current_pathway, pathway_revision) = self.get_with_revision(&pathway.id).await?;
        if current_pathway != *pathway || pathway.status != ComputeStatus::Ready {
            return Err(Error::access_denied("egress update requires the current ready runtime"));
        }
        checks.push(Condition::Revision { key: pathway.key(), revision: pathway_revision });
        checks.extend(self.policy_update_conditions(pathway).await?);
        let request_hash = digest(&(&pathway.id, &pathway.generation, actor, expected_revision, &policy))?;
        if let Some(replay) = self.policy_update_replay(operation_id, &request_hash, &checks).await? { return Ok(replay); }
        let (current, revision) = self.egress_policy(&pathway.id).await?;
        if current.generation != pathway.generation || current.owner != pathway.owner || current.revision != expected_revision {
            return Err(Error::access_denied("egress policy generation or revision mismatch"));
        }
        let next = self.policy_record(pathway, policy, operation_id).await?;
        let record = UpdateRecord {
            operation_id: operation_id.into(), pathway_id: pathway.id.clone(), generation: pathway.generation.clone(),
            actor: actor.into(), request_hash: request_hash.clone(), expected_revision: expected_revision.into(),
            revision: next.revision.clone(), acknowledged: None,
        };
        let mut admission = checks.clone();
        admission.extend([
            Condition::Revision { key: current.key(), revision },
            catalog_condition(&next.catalog_revision),
            Condition::Absent { key: update_key(operation_id) },
            Condition::Absent { key: pending_key(&pathway.id) },
        ]);
        let release = ReleaseRef { operation_id: operation_id.into(), phase: "egress.accepted".into() };
        let accepted = self.audit.commit(
            AuditIntent::new(AuditEvent::new("pathway.egress_policy.accepted").for_operation(operation_id, &release.phase), admission, Some(pathway.expires_at)),
            Batch { operation_id: operation_id.into(), checks: Vec::new(), writes: vec![
                released_item(next.key(), &next, &release)?,
                released_item(update_key(operation_id), &record, &release)?,
                Mutation::Put(Item::new(pending_key(&pathway.id), operation_id.as_bytes().to_vec())),
            ] },
        ).await;
        // Also resolves a concurrent identical request or a commit whose reply was lost.
        match self.policy_update_replay(operation_id, &request_hash, &checks).await? {
            Some(replay) => Ok(replay),
            None => { accepted?; Err(Error::unavailable("accepted egress update is not observable")) },
        }
    }

    pub(crate) async fn acknowledge_egress_update(
        &self, pending: PendingPolicyUpdate, status: EgressStatus, mut checks: Vec<Condition>,
    ) -> Result<EgressStatus> {
        if status.revision != pending.snapshot.revision || status.generation == 0 || !status.ready || status.stopped {
            return Err(Error::access_denied("host did not acknowledge joined egress cutover"));
        }
        let mut record = pending.record;
        record.acknowledged = Some(status.clone());
        checks.extend(pending.conditions);
        let release = ReleaseRef { operation_id: record.operation_id.clone(), phase: "egress.applied".into() };
        self.audit.commit(
            AuditIntent::new(AuditEvent::new("pathway.egress_policy.applied").for_operation(&release.operation_id, &release.phase), checks, None),
            Batch { operation_id: release.operation_id.clone(), checks: Vec::new(), writes: vec![
                released_item(update_key(&record.operation_id), &record, &release)?,
                Mutation::Delete { key: pending_key(&record.pathway_id), expected_revision: None },
            ] },
        ).await?;
        Ok(status)
    }
}

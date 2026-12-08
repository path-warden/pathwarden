//! Durable, completion-fenced workforce assignment scans.
//!
//! A scan is only an observation until every assignment page and user status has
//! been read successfully.  The previous completed inventory remains authoritative
//! while a scan is incomplete or loses its worker/revision fence.
use super::{accepted, key, part, Integration, IntegrationMode, OktaAuthority, Privilege};
use pw_backend::authority::AdmissionChecks;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_okta_client::{AssignedAppUser, OktaClient, UserStatus};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
const PREFIX: &str = "/okta/scans/";
const PAGE_SIZE: u16 = 200;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

mod scheduled;
pub use scheduled::scheduled;
mod applied;
use applied::apply_inventory;
#[cfg(test)]
mod durable_tests;
const CHUNK_SIZE: usize = 64;

fn base(scope: &ScanScope) -> String {
    format!("{PREFIX}{}/{}/{}", part(&scope.cluster), part(&scope.tenant), part(&scope.integration_id))
}
fn active_key(scope: &ScanScope) -> String { format!("{}/active", base(scope)) }
fn inventory_key(scope: &ScanScope) -> String { format!("{}/inventory", base(scope)) }
fn chunk_key(scope: &ScanScope, run_id: &str, index: usize) -> String {
    format!("{}/chunks/{run_id}/{index}", base(scope))
}

/// The immutable binding a worker presents for every read and commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanScope {
    pub cluster: String,
    pub tenant: String,
    pub integration_id: String,
    pub org_id: String,
    pub org_origin: String,
    pub workforce_app_id: String,
    pub integration_revision: u64,
    #[serde(default)]
    pub integration_generation: u64,
    pub worker_id: String,
}

impl ScanScope {
    pub fn enrolled(integration: &Integration, worker_id: impl Into<String>) -> Self {
        Self {
            cluster: integration.cluster.clone(), tenant: integration.tenant.clone(),
            integration_id: integration.integration_id.clone(), org_id: integration.org_id.clone(),
            org_origin: integration.org_origin.clone(),
            workforce_app_id: integration.workforce_app_id.clone(),
            integration_revision: integration.revision,
            integration_generation: integration.generation,
            worker_id: worker_id.into(),
        }
    }
    fn validate(&self, integration: &Integration) -> Result<()> {
        if self.cluster != integration.cluster || self.tenant != integration.tenant
            || self.integration_id != integration.integration_id || self.org_id != integration.org_id
            || self.org_origin != integration.org_origin
            || self.workforce_app_id != integration.workforce_app_id
            || self.integration_revision != integration.revision
            || self.integration_generation != integration.generation
        { return Err(Error::access_denied("scan scope no longer matches enrolled integration")); }
        if self.worker_id.trim().is_empty() { return Err(Error::bad_parameter("worker id is empty")); }
        if integration.lifecycle != super::Lifecycle::Active
            || !integration.enabled || !matches!(integration.mode, IntegrationMode::ReadOnly | IntegrationMode::Managed)
            || !integration.prerequisites.reader || !integration.prerequisites.worker
        { return Err(Error::access_denied("workforce reader and worker are not enabled")); }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ScanRecord {
    run_id: String,
    scope: ScanScope,
    state: ScanState,
    #[serde(default)]
    started_at: Option<u64>,
    #[serde(default)]
    applied_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
enum ScanState { Running, Published, Completed }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryEntry { pub id: String, pub assignment_scope: String, pub status: InventoryStatus }
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum InventoryStatus { Active, Closed, Unknown }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Inventory { pub version: u64, pub scope: ScanScope, pub entries: Vec<InventoryEntry> }

#[derive(Serialize, Deserialize)]
struct StoredInventory {
    release: pw_audit::ReleaseRef,
    inventory: Inventory,
}

#[derive(Serialize, Deserialize)]
struct StoredManifest {
    kind: String,
    release: pw_audit::ReleaseRef,
    version: u64,
    scope: ScanScope,
    run_id: String,
    chunk_revisions: Vec<String>,
}

enum Publication {
    Manifest(StoredManifest),
    Legacy(Inventory),
}

async fn publication(backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, scope: &ScanScope)
    -> Result<(Option<Publication>, Condition)>
{
    super::bound(backend, audit)?;
    let key = inventory_key(scope);
    let item = match backend.get(&key).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Ok((None, Condition::Absent { key })),
        Err(error) => return Err(error),
    };
    let (value, release) = if let Ok(m) = serde_json::from_slice::<StoredManifest>(&item.value) {
        if m.kind != "manifest" || m.chunk_revisions.is_empty() || !valid_run(&m.run_id) {
            return Err(Error::access_denied("invalid inventory manifest"));
        }
        let release = m.release.clone();
        (Publication::Manifest(m), release)
    } else {
        let legacy: StoredInventory = decode(&item)?;
        (Publication::Legacy(legacy.inventory), legacy.release)
    };
    let published = match &value {
        Publication::Manifest(m) => &m.scope,
        Publication::Legacy(i) => &i.scope,
    };
    if published.cluster != scope.cluster || published.tenant != scope.tenant
        || published.integration_id != scope.integration_id
        || published.org_origin != scope.org_origin
        || published.workforce_app_id != scope.workforce_app_id
        || audit.check_release(&release).await?.committed_revision != item.revision
    {
        return Err(Error::access_denied("inventory is not an accepted publication"));
    }
    if published.integration_generation != scope.integration_generation {
        return Ok((None, Condition::Revision { key, revision: item.revision }));
    }
    Ok((Some(value), Condition::Revision { key, revision: item.revision }))
}

fn valid_run(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
        && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

#[derive(Serialize, Deserialize)]
struct StoredChunk {
    version: u64,
    scope: ScanScope,
    entries: Vec<InventoryEntry>,
}

#[derive(Serialize)]
struct ChunkWrite<'a> {
    version: u64,
    scope: &'a ScanScope,
    entries: &'a [InventoryEntry],
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> { serde_json::to_vec(value).map_err(|e| Error::internal(format!("scan state encoding failed: {e}"))) }
fn decode<T: for<'de> Deserialize<'de>>(item: &Item) -> Result<T> { serde_json::from_slice(&item.value).map_err(|e| Error::internal(format!("scan state decoding failed: {e}"))) }

#[derive(Clone)]
enum Admission {
    Operator(AdmissionChecks),
    Scheduled(Vec<Condition>),
}


impl Admission {
    async fn commit<T, F, Fut>(self, operation: F) -> Result<T>
    where
        F: FnOnce(Vec<Condition>) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        match self {
            Self::Operator(checks) => checks.commit(operation).await,
            Self::Scheduled(checks) => operation(checks).await,
        }
    }
}

/// Captured before reading any assignment. Both the enrollment and this run
/// must still be current when its inventory becomes visible.
struct Pending {
    backend: Arc<dyn Backend>,
    admission: Admission,
    enrollment: Condition,
    marker: Condition,
    record: ScanRecord,
    previous_version: u64,
    pointer: Condition,
}

/// Manual entry point retaining the operator's RBAC admission.
async fn start(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    scope: ScanScope,
    run_id: &str,
) -> Result<Pending> {
    let admission = Admission::Operator(operator.authorize(
        backend, Privilege::Scan, &scope.cluster, &scope.tenant, &scope.integration_id,
    ).await?);
    if operator.actor() != scope.worker_id {
        return Err(Error::access_denied("scan worker identity mismatch"));
    }
    start_bound(backend, audit, admission, scope, run_id, None).await
}

async fn start_bound(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    admission: Admission,
    scope: ScanScope,
    run_id: &str,
    expected_marker: Option<Condition>,
) -> Result<Pending> {
    if !valid_run(run_id) {
        return Err(Error::bad_parameter("invalid scan run id"));
    }
    let item = backend.get(&key(&scope.cluster, &scope.tenant, &scope.integration_id)).await?;
    let enrollment = Condition::Revision { key: item.key.clone(), revision: item.revision.clone() };
    let accepted_integration = accepted(
        backend, audit, item, &scope.cluster, &scope.tenant, &scope.integration_id,
    ).await?;
    scope.validate(&accepted_integration)?;
    let record = ScanRecord {
        run_id: run_id.to_owned(), scope, state: ScanState::Running,
        started_at: Some(unix_now()), applied_at: None,
    };
    let marker_key = active_key(&record.scope);
    let (prior, condition) = scheduled::optional(backend, marker_key.clone()).await?;
    if expected_marker.as_ref().is_some_and(|expected| expected != &condition) {
        return Err(Error::already_exists("another workforce worker acquired the run"));
    }
    if let Some(item) = prior {
        let prior: ScanRecord = decode(&item)?;
        if prior.scope.integration_generation == record.scope.integration_generation && prior.state == ScanState::Published {
            return Err(Error::already_exists("published workforce changes await application"));
        }
    }
    let operation_id = format!("{}:start:{run_id}", base(&record.scope));
    let event = AuditEvent::new("okta.scan.started")
        .with("actor", &record.scope.worker_id).for_operation(&operation_id, "commit");
    let bytes = encode(&record)?;
    let receipt = admission.clone().commit(|mut checks| {
        checks.extend([condition, enrollment.clone()]);
        audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
            operation_id: format!("{operation_id}:state"), checks,
            writes: vec![Mutation::Put(Item::new(marker_key.clone(), bytes))],
        })
    }).await?;
    let marker = Condition::Revision { key: marker_key.clone(), revision: receipt.committed_revision };
    let (publication, pointer) = publication(backend, audit, &record.scope).await?;
    let (previous_version, retained) = match &publication {
        Some(Publication::Manifest(m)) => (m.version, Some(m.run_id.as_str())),
        Some(Publication::Legacy(i)) => (i.version, None),
        None => (0, None),
    };
    let pending = Pending { backend: backend.clone(), admission, enrollment, marker, record, previous_version, pointer };
    reclaim_chunks(backend, audit, &pending, retained).await?;
    Ok(pending)
}

async fn reclaim_chunks(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, pending: &Pending, retained: Option<&str>,
) -> Result<()> {
    let scope = &pending.record.scope;
    let prefix = format!("{}/chunks/", base(scope));
    let end = format!("{}0", prefix.trim_end_matches('/'));
    let mut cursor = prefix.clone();
    for page in 0_u64.. {
        let rows = backend.get_range(&cursor, &end, 32).await?;
        let Some(last) = rows.last() else { break };
        // '!' excludes the last key without skipping a longer decimal index.
        cursor.clone_from(&last.key);
        cursor.push('!');
        let more = rows.len() == 32;
        let writes: Vec<_> = rows.into_iter().filter_map(|row| {
            let (run, _) = row.key.strip_prefix(&prefix)?.split_once('/')?;
            (run != pending.record.run_id && retained != Some(run)).then_some(Mutation::Delete {
                key: row.key, expected_revision: Some(row.revision),
            })
        }).collect();
        if !writes.is_empty() {
            let id = format!("{}:gc:{}:{page}", base(scope), pending.record.run_id);
            let event = AuditEvent::new("okta.scan.chunks.reclaimed")
                .with("actor", &scope.worker_id).for_operation(&id, "commit");
            pending.admission.clone().commit(|mut checks| async move {
                checks.extend([pending.enrollment.clone(), pending.marker.clone(), pending.pointer.clone()]);
                audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
                    operation_id: format!("{id}:state"), checks, writes,
                }).await.map(|_| ())
            }).await?;
        }
        if !more { break; }
    }
    Ok(())
}

/// Read the last completed inventory. Incomplete runs never replace this value.
pub async fn inventory(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    scope: &ScanScope,
) -> Result<Option<Inventory>> {
    let admission = operator.authorize(backend, Privilege::ViewPersonalData, &scope.cluster, &scope.tenant, &scope.integration_id).await?;
    admission.commit(|mut checks| async move {
        let (value, conditions) = snapshot(backend, audit, scope).await?;
        checks.extend(conditions);
        backend.watermark(&checks).await?;
        Ok(value)
    }).await
}

async fn snapshot(backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, scope: &ScanScope) -> Result<(Option<Inventory>, Vec<Condition>)> {
    let (value, pointer) = publication(backend, audit, scope).await?;
    let mut conditions = vec![pointer];
    let m = match value {
        None => return Ok((None, conditions)),
        Some(Publication::Legacy(i)) => return Ok((Some(i), conditions)),
        Some(Publication::Manifest(m)) => m,
    };
    let StoredManifest { version, scope: published_scope, run_id, chunk_revisions, .. } = m;
    let mut entries = Vec::new();
    for (index, chunk_revision) in chunk_revisions.into_iter().enumerate() {
        let chunk_key = chunk_key(scope, &run_id, index);
        let chunk_item = backend.get(&chunk_key).await?;
        if chunk_item.revision != chunk_revision {
            return Err(Error::access_denied("inventory chunk revision changed"));
        }
        let chunk: StoredChunk = decode(&chunk_item)?;
        if chunk.version != version || chunk.scope != published_scope {
            return Err(Error::access_denied("inventory chunk is not bound to its manifest"));
        }
        entries.extend(chunk.entries);
        conditions.push(Condition::Revision { key: chunk_key, revision: chunk_item.revision });
    }
    Ok((Some(Inventory { version, scope: published_scope, entries }), conditions))

}

async fn resume_pending(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, scope: &ScanScope, run_id: &str,
) -> Result<Pending> {
    let item = backend.get(&active_key(scope)).await?;
    let record: ScanRecord = decode(&item)?;
    if record.state != ScanState::Running || record.run_id != run_id || record.scope != *scope {
        return Err(Error::access_denied("scan checkpoint is not the active run"));
    }
    let release = pw_audit::ReleaseRef { operation_id: format!("{}:start:{run_id}",base(scope)), phase: "commit".into() };
    if audit.check_release(&release).await?.committed_revision != item.revision {
        return Err(Error::access_denied("unaccepted workforce worker marker"));
    }
    let enrollment_item = backend.get(&key(&scope.cluster, &scope.tenant, &scope.integration_id)).await?;
    let integration = accepted(backend, audit, enrollment_item.clone(), &scope.cluster, &scope.tenant, &scope.integration_id).await?;
    scope.validate(&integration)?;
    let (publication, pointer) = publication(backend, audit, scope).await?;
    let previous_version = publication.as_ref().map(|p| match p {
        Publication::Manifest(m) => m.version,
        Publication::Legacy(i) => i.version,
    }).unwrap_or(0);
    Ok(Pending {
        backend: backend.clone(),
        admission: Admission::Scheduled(Vec::new()),
        enrollment: Condition::Revision { key: enrollment_item.key, revision: enrollment_item.revision },
        marker: Condition::Revision { key: item.key, revision: item.revision },
        record, previous_version, pointer,
    })
}


pub async fn run(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    client: &OktaClient,
    scope: ScanScope,
    run_id: &str,
) -> Result<u64> {
    let (client_origin, client_app) = client.enrolled_scope();
    if client_origin.trim_end_matches('/') != scope.org_origin || client_app != scope.workforce_app_id {
        return Err(Error::access_denied("reader is not bound to this enrollment"));
    }
    // Keep the previous complete publication available while the new provider
    // read is in flight. This internal snapshot is not an operator data read.
    let pending = start(backend, audit, operator, scope, run_id).await?;
    let previous = snapshot(backend, audit, &pending.record.scope).await?.0;
    let observed = read_complete(client, &pending.record.scope, previous.as_ref()).await?;
    let scope = pending.record.scope.clone();
    let admission = pending.admission.clone();
    let version = finish_published(audit, pending, observed).await?;
    apply_inventory(backend, audit, admission, &scope, run_id).await?;
    Ok(version)
}

/// Durable status for the workforce scheduler and operator status surfaces.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduleStatus {
    pub last_success_at: Option<u64>,
    pub pending: bool,
    pub pages_staged: usize,
    pub failed_attempts: u32,
    pub retry_not_before: Option<u64>,
}

pub async fn schedule_status(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    integration: &Integration,
) -> Result<ScheduleStatus> {
    let scope = ScanScope::enrolled(integration, "");
    let marker = match backend.get(&active_key(&scope)).await {
        Ok(item) => Some(decode::<ScanRecord>(&item)?),
        Err(Error::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let pending = marker.as_ref().is_some_and(|r| r.scope.integration_generation == scope.integration_generation && r.state != ScanState::Completed);
    let last_success_at = applied::last_success(backend, audit, &scope).await?.and_then(|r| r.started_at);
    let progress = scheduled::progress(backend,audit,&scope,marker.as_ref()).await?.unwrap_or((0,0,None));
    Ok(ScheduleStatus {
        last_success_at, pending,
        pages_staged: progress.0, failed_attempts: progress.1, retry_not_before: progress.2,
    })
}

/// Immediate operator scans use the client's bounded complete assignment reader.
async fn read_complete(
    client: &OktaClient,
    scope: &ScanScope,
    previous: Option<&Inventory>,
) -> Result<Vec<AssignedAppUser>> {
    let mut all = client.assigned_app_user_statuses(&scope.workforce_app_id, PAGE_SIZE).await
        .map_err(|_| Error::unavailable("provider inventory read failed"))?;
    let present: std::collections::HashSet<String> = all.iter().map(|item| item.id.clone()).collect();
    if let Some(previous) = previous {
        for old in &previous.entries {
            if present.contains(old.id.as_str()) {
                continue;
            }
            // A disappeared assignment must be checked against the provider's
            // authoritative membership and user object before deactivation.
            let still_active = client.confirms_active_assignment(&scope.workforce_app_id, &old.id).await
                .map_err(|_| Error::unavailable("provider absence verification failed"))?;
            if still_active {
                return Err(Error::unavailable("assignment membership changed during scan"));
            }
            // Already-closed rows need no repeated tombstone; active rows are
            // closed only after the authoritative absence proof above.
            if old.status == InventoryStatus::Active {
                all.push(AssignedAppUser {
                    id: old.id.clone(), scope: old.assignment_scope.clone(), status: UserStatus::Closed,
                });
            }
        }
    }
    Ok(all)
}


async fn finish_published(audit: &Arc<dyn Log>, pending: Pending, observed: Vec<AssignedAppUser>)
    -> Result<u64> {
    if observed.iter().any(|entry| matches!(entry.status, UserStatus::Unknown)
        || !matches!(entry.scope.as_str(), "USER" | "GROUP"))
    {
        return Err(Error::unavailable("inventory contains an unknown status or assignment scope"));
    }
    let Pending { backend, admission, enrollment, marker, mut record, previous_version, pointer } = pending;
    let scope = &record.scope;
    let mut entries = observed.into_iter().map(entry).collect::<Vec<_>>();
    entries.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    // A user can move across pages during enumeration. Neither observation
    // proves which assignment is current; keep the previous complete snapshot.
    if entries.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(Error::unavailable("assignment appeared more than once during scan"));
    }
    let version = previous_version.checked_add(1).ok_or_else(|| Error::internal("inventory version exhausted"))?;
    let chunk_count = entries.len().div_ceil(CHUNK_SIZE).max(1);
    let mut chunk_revisions = Vec::with_capacity(chunk_count);
    let mut chunk_checks = Vec::with_capacity(chunk_count);
    for index in 0..chunk_count {
        let start = index * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(entries.len());
        let key = chunk_key(scope, &record.run_id, index);
        let chunk = ChunkWrite { version, scope, entries: &entries[start..end] };
        let chunk_operation = format!("{}:chunk:{}:{index}", base(scope), record.run_id);
        let event = AuditEvent::new("okta.scan.chunk.staged")
            .with("actor", &scope.worker_id)
            .with("version", version.to_string())
            .with("chunk", index.to_string())
            .for_operation(&chunk_operation, "commit");
        let bytes = encode(&chunk)?;
        // Crash after staging, before manifest commit. Reuse only our exact
        // bytes at the revision authorized for this run and chunk.
        match backend.get(&key).await {
            Ok(item) => {
                if item.value != bytes || audit.check_release(&event.release_ref()).await?.committed_revision != item.revision {
                    return Err(Error::access_denied("staged workforce chunk changed"));
                }
                chunk_revisions.push(item.revision.clone());
                chunk_checks.push(Condition::Revision { key, revision: item.revision });
                continue;
            }
            Err(Error::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        let writes = vec![Mutation::Put(Item::new(key.clone(), bytes))];
        let absent = Condition::Absent { key: key.clone() };
        let enrollment_check = enrollment.clone();
        let marker_check = marker.clone();
        let receipt = admission.clone().commit(|mut checks| async move {
            checks.extend([enrollment_check, marker_check, absent]);
            audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
                operation_id: format!("{chunk_operation}:state"), checks, writes,
            }).await
        }).await?;
        chunk_revisions.push(receipt.committed_revision.clone());
        chunk_checks.push(Condition::Revision { key, revision: receipt.committed_revision });
    }
    record.state = ScanState::Published;
    let operation_id = format!("{}:finish:{}", base(scope), record.run_id);
    let event = AuditEvent::new("okta.scan.completed")
        .with("actor", &scope.worker_id)
        .with("cluster", scope.cluster.clone())
        .with("tenant", scope.tenant.clone())
        .with("integration", scope.integration_id.clone())
        .with("version", version.to_string())
        .for_operation(&operation_id, "commit");
    let manifest = StoredManifest {
        kind: "manifest".into(), release: event.release_ref(), version, scope: scope.clone(),
        run_id: record.run_id.clone(), chunk_revisions,
    };
    let writes = vec![
        Mutation::Put(Item::new(inventory_key(scope), encode(&manifest)?)),
        Mutation::Put(Item::new(active_key(scope), encode(&record)?)),
    ];
    admission.commit(|mut checks| async move {
        checks.extend(chunk_checks);
        checks.extend([enrollment, marker, pointer]);
        audit.commit(AuditIntent::new(event, checks.clone(), None), Batch {
            operation_id: format!("{operation_id}:state"), checks, writes,
        }).await
    }).await?;
    Ok(version)
}
#[cfg(test)]
async fn finish(audit: &Arc<dyn Log>, pending: Pending, observed: Vec<AssignedAppUser>) -> Result<u64> {
    let (backend, admission, scope, id) = (pending.backend.clone(), pending.admission.clone(), pending.record.scope.clone(), pending.record.run_id.clone());
    let version = finish_published(audit, pending, observed).await?;
    apply_inventory(&backend, audit, admission, &scope, &id).await?;
    Ok(version)
}

fn entry(value: AssignedAppUser) -> InventoryEntry {
    InventoryEntry { id: value.id, assignment_scope: value.scope, status: match value.status { UserStatus::Active => InventoryStatus::Active, UserStatus::Closed => InventoryStatus::Closed, UserStatus::Unknown => InventoryStatus::Unknown } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{tests::{integration, operator}, Stored};
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_rbac::Action;

    // Seed an accepted enrollment as a precondition; this is not a cutover test.
    async fn enrolled(audit: &Arc<dyn Log>, integration: Integration, operation: &str) -> Result<()> {
        let key = key(&integration.cluster, &integration.tenant, &integration.integration_id);
        let event = AuditEvent::new("okta.integration.changed").for_operation(operation, "commit");
        let value = encode(&Stored { integration, release: event.release_ref() })?;
        audit.commit(AuditIntent::new(event, vec![], None), Batch {
            operation_id: format!("{operation}:state"), checks: vec![],
            writes: vec![Mutation::Put(Item::new(key, value))],
        }).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a04_interrupted_superseded_and_disabled_runs_preserve_the_last_inventory() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let auth = operator(backend.clone(), audit.clone(), vec![Action::OktaScan, Action::OktaViewPersonalData], vec!["okta-operator".into()]).await?;
        let mut current = integration();
        current.revision = 2;
        current.active_revision = Some(1);
        current.mode = IntegrationMode::ReadOnly;
        current.prerequisites.reader = true;
        current.prerequisites.worker = true;
        current.reader_credential_ref = Some("env:READER".into());
        enrolled(&audit, current.clone(), "fixture-enrollment").await?;
        let scope = ScanScope::enrolled(&current, auth.actor());
        let begin = |id| start(&backend, &audit, &auth, scope.clone(), id);
        let row = |status| AssignedAppUser { id: "00u1".into(), scope: "GROUP".into(), status };
        let superseded = begin("A").await?;
        let healthy = begin("B").await?;
        assert_eq!(finish(&audit, healthy, vec![row(UserStatus::Closed)]).await?, 1);
        assert!(finish(&audit, superseded, vec![row(UserStatus::Active)]).await.is_err());
        let interrupted = begin("C").await?;
        assert!(finish(&audit, interrupted, vec![row(UserStatus::Unknown)]).await.is_err());
        let mut direct = row(UserStatus::Active);
        direct.scope = "USER".into();
        assert!(finish(&audit, begin("moving_assignment").await?,
            vec![row(UserStatus::Closed), direct]).await.is_err());
        let mut unclassified = row(UserStatus::Active);
        unclassified.scope = "UNRECOGNIZED".into();
        assert!(finish(&audit, begin("unknown_scope").await?,
            vec![unclassified]).await.is_err());
        let disabled = begin("D").await?;
        current.enabled = false;
        current.revision += 1;
        enrolled(&audit, current, "fixture-disabled").await?;
        assert!(finish(&audit, disabled, vec![]).await.is_err());
        let last = inventory(&backend, &audit, &auth, &scope).await?.ok_or_else(|| Error::not_found("inventory"))?;
        assert_eq!(last.version, 1);
        assert_eq!(last.entries, vec![InventoryEntry { id: "00u1".into(), assignment_scope: "GROUP".into(), status: InventoryStatus::Closed }]);
        let unprivileged = operator(backend.clone(), audit.clone(), vec![Action::OktaTest], vec!["okta-operator".into()]).await?;
        assert!(inventory(&backend, &audit, &unprivileged, &scope).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn a04_publishes_multiple_chunks_only_after_the_complete_scan() -> Result<()> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let auth = operator(backend.clone(), audit.clone(), vec![Action::OktaScan, Action::OktaViewPersonalData], vec!["okta-operator".into()]).await?;
        let mut current = integration();
        current.revision = 2;
        current.active_revision = Some(1);
        current.mode = IntegrationMode::ReadOnly;
        current.prerequisites.reader = true;
        current.prerequisites.worker = true;
        current.reader_credential_ref = Some("env:READER".into());
        enrolled(&audit, current.clone(), "fixture-multi-enrollment").await?;
        let scope = ScanScope::enrolled(&current, auth.actor());
        let pending = start(&backend, &audit, &auth, scope.clone(), "multi").await?;
        let entries = (0..(CHUNK_SIZE + 1)).map(|i| AssignedAppUser {
            id: format!("00u{i:03}"), scope: "GROUP".into(), status: UserStatus::Active,
        }).collect();
        assert_eq!(finish(&audit, pending, entries).await?, 1);
        let published = inventory(&backend, &audit, &auth, &scope).await?
            .ok_or_else(|| Error::internal("published multi-chunk inventory missing"))?;
        assert_eq!(published.entries.len(), CHUNK_SIZE + 1);
        assert_eq!(published.entries[CHUNK_SIZE].id, format!("00u{CHUNK_SIZE:03}"));
        // Model a lost worker after staged writes but before manifest commit.
        // More than one range page must be reclaimed, including chunks sorted
        // beyond the currently published run.
        let orphans = (0..35).map(|index| Mutation::Put(Item::new(
            chunk_key(&scope, "orphan", index), b"unpublished".to_vec(),
        ))).collect();
        backend.conditional_batch(Batch {
            operation_id: "fixture-orphans".into(), checks: vec![], writes: orphans,
        }).await?;
        assert!(finish(&audit, start(&backend, &audit, &auth, scope.clone(), "failed").await?,
            vec![AssignedAppUser { id: "00u000".into(), scope: "GROUP".into(), status: UserStatus::Active },
                 AssignedAppUser { id: "00u000".into(), scope: "GROUP".into(), status: UserStatus::Active }]).await.is_err());
        let prefix = format!("{}/chunks/orphan/", base(&scope));
        assert!(backend.get_range(&prefix, &format!("{prefix}:"), 1).await?.is_empty());
        assert_eq!(inventory(&backend, &audit, &auth, &scope).await?, Some(published));
        let replacement = StoredChunk { version: 1, scope: scope.clone(), entries: vec![] };
        let replace_event = AuditEvent::new("okta.scan.test.chunk-replaced").for_operation("fixture-replace", "commit");
        audit.commit(AuditIntent::new(replace_event, vec![], None), Batch {
            operation_id: "fixture-replace:state".into(), checks: vec![],
            writes: vec![Mutation::Put(Item::new(chunk_key(&scope, "multi", 0), encode(&replacement)?))],
        }).await?;
        assert!(inventory(&backend, &audit, &auth, &scope).await.is_err());
        Ok(())
    }
}

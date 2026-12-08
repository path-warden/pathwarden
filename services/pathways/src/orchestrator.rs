//! The Pathways orchestrator: the backend-agnostic lifecycle core (design.md §3.1; Requirements 1,
//! 6, 9, 11, 13).

use crate::policy::PathwayPolicy;
use crate::readiness::ReadinessProbe;
use crate::record::{
    Admission, CleanupQueue, CleanupStatus, Operation, OperationKind, OperationState, Pathway,
    PathwayStore, Phase, ReservationRequest, OWNER_LABEL,
};
use pw_audit::{events, AuditEvent, Log};
use pw_backend::authority::AdmissionChecks;
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, CertIdentity};
use pw_locks::LockStore;
use pw_pathways::{
    BackendRegistry, ComputeStatus, Delegator, InjectedIdentity, PathwaySpec,
    RuntimeScope, VmBackend, VmHandle,
};
use pw_rbac::{Action, Checker, ResourceKind};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use sha2::{Digest, Sha256};

mod maintenance;

use crate::admission::{AdmissionDiagnostics, AdmissionPolicy};

/// A create request: the backend-agnostic spec plus the roles to delegate into the Pathway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateReq {
    pub spec: PathwaySpec,
    #[serde(default)]
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicyView {
    pub revision: String,
    pub policy: pw_pathways::EgressPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateEgressReq {
    pub expected_revision: String,
    pub policy: pw_pathways::EgressPolicy,
}

/// Construction dependencies for the [`Orchestrator`].
pub struct OrchestratorDeps {
    pub backends: BackendRegistry,
    pub admission: AdmissionPolicy,
    /// Pin the loaded qualification to its accepted startup configuration revision.
    pub profile_config_checks: Vec<pw_backend::Condition>,
    pub store: PathwayStore,
    /// The cluster authorization checker. Wiring a [`pw_rbac::DynamicChecker`] here lets runtime role
    /// edits take effect on Pathway decisions without a restart (Requirement 8.4).
    pub rbac: Arc<dyn Checker>,
    pub locks: Arc<dyn LockStore>,
    pub audit: Arc<dyn Log>,
    pub delegator: Arc<dyn Delegator>,
    pub readiness: Arc<dyn ReadinessProbe>,
    pub policy: PathwayPolicy,
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub readiness_timeout: Duration,
    pub default_backend: Option<String>,
    /// Optional live config handle (specs/admin-web-ui; Requirement 11.2). When present, per-create
    /// limit checks read the *current* Pathways limits from it, so an admin's runtime change takes
    /// effect without a restart. When `None`, the static `policy` is used (unchanged behavior).
    pub config: Option<Arc<pw_config::ConfigHandle>>,
}

pub struct Orchestrator {
    backends: BackendRegistry,
    admission: AdmissionPolicy,
    profile_config_checks: Vec<pw_backend::Condition>,
    store: PathwayStore,
    rbac: Arc<dyn Checker>,
    locks: Arc<dyn LockStore>,
    audit: Arc<dyn Log>,
    delegator: Arc<dyn Delegator>,
    readiness: Arc<dyn ReadinessProbe>,
    policy: PathwayPolicy,
    proxy_addr: String,
    proxy_sni: String,
    readiness_timeout: Duration,
    default_backend: Option<String>,
    config: Option<Arc<pw_config::ConfigHandle>>,
    owners: RuntimeOwnerStore,
    recovery_cursors: Mutex<HashMap<String, Option<String>>>,
}

/// Fresh owner authority for a delegated guest registering its own runtime tunnel.
pub struct GuestAdmission {
    pub owner: AuthContext,
    pub runtime: pw_pathways::RuntimeIdentity,
    pub operation_id: String,
    pub checks: AdmissionChecks,
    pub expires_at: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeOwnerKey {
    pub pathway_id: String,
    pub generation: String,
}

/// Process-local possession proof. It is intentionally not serialized and is empty after restart.
#[derive(Clone, Default)]
pub struct RuntimeOwnerStore {
    owners: Arc<Mutex<HashMap<RuntimeOwnerKey, AuthContext>>>,
}

impl RuntimeOwnerStore {
    fn insert(&self, key: RuntimeOwnerKey, owner: AuthContext) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.insert(key, owner);
        }
    }

    pub fn get(&self, key: &RuntimeOwnerKey) -> Result<AuthContext> {
        self.owners
            .lock()
            .map_err(|_| Error::unavailable("runtime owner store unavailable"))?
            .get(key)
            .cloned()
            .ok_or_else(|| Error::access_denied("runtime owner possession proof unavailable"))
    }

    fn remove(&self, key: &RuntimeOwnerKey) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.remove(key);
        }
    }

    fn clear(&self) {
        if let Ok(mut owners) = self.owners.lock() {
            owners.clear();
        }
    }
}

/// The orchestration core. Backend-agnostic: every backend (mock, Firecracker, remote) is driven
/// Inject a synthetic `username` trait so RBAC selectors like `owner: {{internal.username}}` resolve
/// against the caller's certificate subject CN.
fn rbac_identity(id: &pw_identity::Identity) -> pw_identity::Identity {
    let mut ident = id.clone();
    ident
        .traits
        .entry("username".to_string())
        .or_insert_with(|| vec![id.username.clone()]);
    ident
}

fn spec_digest(spec: &PathwaySpec) -> Result<String> {
    let bytes = serde_json::to_vec(spec)
        .map_err(|error| Error::internal(format!("Pathway request encode: {error}")))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

impl Orchestrator {
    pub fn new(deps: OrchestratorDeps) -> Self {
        Orchestrator {
            backends: deps.backends,
            admission: deps.admission,
            profile_config_checks: deps.profile_config_checks,
            store: deps.store,
            rbac: deps.rbac,
            locks: deps.locks,
            audit: deps.audit,
            delegator: deps.delegator,
            readiness: deps.readiness,
            policy: deps.policy,
            proxy_addr: deps.proxy_addr,
            proxy_sni: deps.proxy_sni,
            readiness_timeout: deps.readiness_timeout,
            default_backend: deps.default_backend,
            config: deps.config,
            owners: RuntimeOwnerStore::default(),
            recovery_cursors: Mutex::new(HashMap::new()),
        }
    }

    /// The effective Pathways policy for this decision. Reads the live config snapshot when a
    /// [`ConfigHandle`](pw_config::ConfigHandle) is wired (so runtime limit changes take effect);
    /// otherwise falls back to the static policy built at construction.
    async fn live_policy(&self, checks: &mut AdmissionChecks) -> Result<PathwayPolicy> {
        if let Some(config) = &self.config {
            let (snapshot, authority) = config.authority_snapshot().await?;
            checks.extend(authority);
            if let Some(pathways) = snapshot.pathways.as_ref() {
                return PathwayPolicy::from_config(pathways);
            }
        }
        Ok(self.policy.clone())
    }

    pub fn admission_diagnostics(&self) -> AdmissionDiagnostics {
        self.admission.diagnostics()
    }

    /// Access to the registered backends (used by the reconcile/reaper loops).
    pub fn backends(&self) -> &BackendRegistry {
        &self.backends
    }

    /// Backend selected when a create request omits its backend.
    pub fn default_backend(&self) -> Option<&str> {
        self.default_backend.as_deref()
    }

    /// Process-local owner proof for the exact runtime generation. Missing after restart is a
    /// deliberate fail-closed condition.
    pub fn runtime_owner(&self, pathway_id: &str, generation: &str) -> Result<AuthContext> {
        self.owners.get(&RuntimeOwnerKey {
            pathway_id: pathway_id.to_string(),
            generation: generation.to_string(),
        })
    }
    /// Current owner authority and stable runtime predicates; lifecycle revisions are not
    /// lifetime grants because provisioning legitimately advances them.
    pub(crate) async fn egress_owner_admission(&self, pathway: &Pathway, egress: &pw_pathways::EgressPolicy) -> Result<(AuthContext, AdmissionChecks)> {
        if !matches!(pathway.status, ComputeStatus::Provisioning | ComputeStatus::Ready) {
            return Err(Error::access_denied("runtime is not serving"));
        }
        let owner = self.runtime_owner(&pathway.id, &pathway.generation)?;
        let certificate = owner.certificate()
            .ok_or_else(|| Error::access_denied("runtime owner certificate provenance missing"))?;
        let mut checks = self.authorize_action(certificate, pathway, Action::Read).await?;
        self.live_policy(&mut checks).await?.effective(&owner.identity().roles).check_egress(egress)?;
        checks.add_conditions(self.store.validate_runtime_authority(pathway, pathway.host_binding.as_ref()).await?);
        Ok((owner, checks))
    }

    pub async fn guest_admission(&self, leaf: &CertIdentity) -> Result<GuestAdmission> {
        let route = leaf.route_to_app.as_ref()
            .ok_or_else(|| Error::access_denied("guest certificate lacks pathway audience"))?;
        let id = route.name.strip_prefix("pathway/")
            .filter(|id| !id.is_empty() && !id.contains('/'))
            .ok_or_else(|| Error::access_denied("invalid guest pathway audience"))?;
        if route.session_id != id || route.target_port != 0 || route.cluster != leaf.cluster
            || leaf.renewable || leaf.bot_name.is_some() || leaf.bot_instance.is_some()
            || leaf.generation.is_some() || leaf.host_binding.is_some()
            || leaf.route_to_database.is_some() || leaf.route_to_cluster.is_some()
            || leaf.is_expired(SystemTime::now())
        {
            return Err(Error::access_denied("guest certificate exceeds its finite audience"));
        }
        let pathway = self.store.get(id).await?;
        if pathway.owner != leaf.identity.username {
            return Err(Error::access_denied("guest certificate does not own this runtime"));
        }
        let (snapshot, _) = self.egress_policy_snapshot(&pathway).await?;
        let (owner, checks) = self.egress_owner_admission(&pathway, &snapshot.policy).await?;
        Ok(GuestAdmission {
            owner, checks,
            runtime: pw_pathways::RuntimeIdentity {
                pathway_id: pathway.id, owner: pathway.owner, generation: pathway.generation,
            },
            operation_id: pathway.operation_id,
            expires_at: pathway.expires_at.min(leaf.not_after),
        })
    }

    pub(crate) fn guest_registered(&self, runtime: &pw_pathways::RuntimeIdentity, operation_id: &str) -> Result<bool> {
        let scope = runtime.registration_scope(operation_id)?;
        Ok(self.readiness.registered(&format!("pathway/{}", runtime.pathway_id), &scope))
    }

    pub(crate) async fn egress_policy_snapshot(
        &self, pathway: &Pathway,
    ) -> Result<(pw_pathways::EgressPolicySnapshot, Vec<pw_backend::Condition>)> {
        let (policy, revision) = self.store.egress_policy(&pathway.id).await?;
        if policy.generation != pathway.generation || policy.owner != pathway.owner {
            return Err(Error::access_denied("egress policy owner or generation mismatch"));
        }
        let conditions = policy.conditions(revision);
        Ok((policy.into_snapshot(), conditions))
    }
    /// Success means the accepted revision has a durable, joined host acknowledgement.
    /// An unavailable host leaves the operation pending and the previous grants revoked.
    pub async fn update_egress_policy(
        &self,
        caller: &CertIdentity,
        pathway_id: &str,
        operation_id: &str,
        expected_revision: &str,
        policy: pw_pathways::EgressPolicy,
        caller_checks: Vec<pw_backend::Condition>,
    ) -> Result<pw_pathways::EgressStatus> {
        let pathway = self.store.get(pathway_id).await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        let mut checks = self.authorize_action(caller, &pathway, Action::Write).await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        if expected_revision.is_empty() || expected_revision.len() > 128 {
            return Err(Error::bad_parameter("invalid expected egress revision"));
        }
        let handle = pathway.handle.as_ref()
            .ok_or_else(|| Error::unavailable("pathway has no runtime"))?;
        let backend = self.backends.get(&pathway.backend)?;
        checks.add_conditions(caller_checks);
        // The actor may administer someone else's runtime; the owner's current authority
        // must still participate in the same acceptance transaction.
        let (_, owner_checks) = self.egress_owner_admission(&pathway, &policy).await?;
        checks.add_conditions(owner_checks.conditions().to_vec());
        let mut update = self.store.begin_egress_update(
            &pathway, &caller.identity.username, expected_revision, policy, operation_id,
            checks.conditions().to_vec(),
        ).await?;
        if let Some(status) = update.take_acknowledgement() { return Ok(status); }
        let pending = self.store.prepare_egress_delivery(update).await?;
        let mut delivery_checks = checks.conditions().to_vec();
        delivery_checks.extend(self.store.policy_update_conditions(&pathway).await?);
        let mut release_checks = delivery_checks.clone();
        release_checks.extend(pending.conditions.clone());
        let release = self.release_phase(
            operation_id, "egress.deliver", "pathway.egress_policy.delivery.authorized",
            RuntimeScope::UpdateEgress(handle, &pending.expected_revision, &pending.snapshot),
            &[("pathway", pathway.id.clone())], release_checks,
        ).await?;
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            backend.update_egress_released(handle, &pending.expected_revision, &pending.snapshot, &release, self.audit.as_ref()),
        ).await.map_err(|_| Error::unavailable("egress cutover acknowledgement pending"))??;
        self.store.acknowledge_egress_update(pending, status, delivery_checks).await
    }


    /// Clear process-local owner proofs during an orderly service shutdown.
    pub fn clear_runtime_owners(&self) {
        self.owners.clear();
    }



    /// Access to the record store (used by the background loops).
    pub fn store(&self) -> &PathwayStore {
        &self.store
    }

    async fn emit(&self, kind: &str, id: &str, owner: &str, backend: &str, detail: &str) {
        let _ = self
            .audit
            .emit(
                AuditEvent::new(kind)
                    .with("pathway", id)
                    .with("owner", owner)
                    .with("backend", backend)
                    .with("detail", detail),
            )
            .await;
    }

    /// Persist failure ownership before cleanup. Unknown provisioning outcomes retain capacity.
    async fn fail(&self, p: &mut Pathway, reason: &str) {
        // Revoke admission before any destroy attempt; terminal races cannot open new flows.
        let _ = self.store.revoke_runtime_authority(p).await;
        let cleanup = async {
            let mut operation = self
                .store
                .operation(&p.operation_id)
                .await?
                .ok_or_else(|| {
                    Error::access_denied("failed Pathway operation ownership missing")
                })?;
            p.status = ComputeStatus::Failed;
            self.store
                .advance(&mut operation, Phase::CleanupPending, Some(p), Vec::new())
                .await?;
            if let Some(handle) = self.store.allocation_handle(p).await? {
                self.store
                    .advance(&mut operation, Phase::DestroyRequested, Some(p), Vec::new())
                    .await?;
                self.backends.get(&p.backend)?.destroy(&handle).await?;
                self.store
                    .advance(
                        &mut operation,
                        Phase::DestroyAcknowledged,
                        Some(p),
                        Vec::new(),
                    )
                    .await?;
            }
            Ok::<(), Error>(())
        }
        .await;
        let cleanup_complete = match cleanup {
            Ok(()) => true,
            Err(Error::Unavailable(_)) => self
                .safety_cleanup(p, &format!("cleanup:{}:{}", p.id, p.generation), Vec::new())
                .await
                .is_ok(),
            Err(_) => false,
        };
        if cleanup_complete {
            self.owners.remove(&RuntimeOwnerKey {
                pathway_id: p.id.clone(),
                generation: p.generation.clone(),
            });
        }
        self.emit(events::PATHWAY_FAILED, &p.id, &p.owner, &p.backend, reason)
            .await;
    }

    /// Evaluate current role policy and return the monitored admission proof.
    async fn authorize_action(
        &self,
        caller: &CertIdentity,
        p: &Pathway,
        action: Action,
    ) -> Result<AdmissionChecks> {
        let mut checks = self
            .rbac
            .check_access(
                &rbac_identity(&caller.identity),
                ResourceKind::Pathway,
                action,
                &p.rbac_labels(),
            )
            .await?;
        checks.extend(self.locks.check_guarded(&caller.identity.username).await?);
        checks.add_conditions(caller.account_authority()?.to_vec());
        Ok(checks)
    }

    /// Commit and verify a scoped release before invoking any runtime effect. The authorization
    /// is bound to the current persisted record revision and its expiry, so a stale phase cannot
    /// authorize a replaced record.
    async fn release_phase(
        &self,
        operation_id: &str,
        phase: &str,
        kind: &str,
        scope: RuntimeScope<'_>,
        fields: &[(&str, String)],
        mut checks: Vec<pw_backend::Condition>,
    ) -> Result<pw_audit::ReleaseRef> {
        let release = pw_audit::ReleaseRef {
            operation_id: operation_id.to_string(),
            phase: phase.to_string(),
        };
        let mut event = AuditEvent::new(kind).for_operation(operation_id, phase);
        for (key, value) in fields {
            event = event.with(*key, value.clone());
        }
        let digest = scope.fingerprint(&release)?;
        event = event.with("scope_hash", digest);
        let record_id = fields
            .iter()
            .find_map(|(key, value)| (*key == "pathway").then_some(value))
            .ok_or_else(|| Error::internal("release missing pathway identity"))?;
        let (record, record_revision) = self.store.get_with_revision(record_id).await?;
        checks.push(pw_backend::Condition::Revision {
            key: record.key(),
            revision: record_revision,
        });
        checks.push(PathwayStore::no_cleanup(&record.id));
        let receipt = self
            .audit
            .commit(
                pw_audit::AuditIntent::new(event, checks, Some(record.expires_at)),
                pw_backend::Batch {
                    operation_id: operation_id.to_string(),
                    checks: Vec::new(),
                    writes: Vec::new(),
                },
            )
            .await?;
        let checked = self.audit.check_release(&release).await?;
        if checked.scope_hash.is_none() {
            return Err(Error::access_denied("scoped release missing"));
        }
        if receipt.operation_id != release.operation_id || checked.phase != release.phase {
            return Err(Error::internal("audit release reference mismatch"));
        }
        Ok(release)
    }

    /// Create or replay an operation. An uncertain in-flight outcome returns persisted Pending
    /// metadata rather than dispatching a second allocation.
    pub async fn create(
        &self,
        owner: &AuthContext,
        operation_id: &str,
        mut req: CreateReq,
        caller_checks: Vec<pw_backend::Condition>,
    ) -> Result<Pathway> {
        // Caller-supplied credentials are neither persisted nor included in request fingerprints.
        req.spec.identity = None;
        let request_bytes = serde_json::to_vec(&req)
            .map_err(|error| Error::bad_parameter(format!("invalid Pathway request: {error}")))?;
        let request_hash = format!("{:x}", Sha256::digest(request_bytes));
        let existing = self.store.operation(operation_id).await?;
        if let Some(operation) = &existing {
            PathwayStore::check_operation(
                operation,
                &owner.identity().username,
                &request_hash,
                OperationKind::Create,
            )?;
        }
        let mut spec = existing
            .as_ref()
            .map_or(req.spec, |operation| operation.spec.clone());
        if spec.backend.is_empty() {
            spec.backend = self.default_backend.clone().ok_or_else(|| {
                Error::bad_parameter("no backend specified and no default configured")
            })?;
        }
        let owner_name = owner.identity().username.clone();
        let mut create_labels = spec.labels.clone();
        create_labels.insert(OWNER_LABEL.to_string(), owner_name.clone());
        let mut create_checks = match self
            .rbac
            .check_access(
                &rbac_identity(owner.identity()),
                ResourceKind::Pathway,
                Action::Create,
                &create_labels,
            )
            .await
        {
            Ok(checks) => checks,
            Err(e) => {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "rbac",
                )
                .await;
                return Err(e);
            }
        };
        create_checks.add_conditions(caller_checks);
        if let Some(certificate) = owner.certificate() {
            create_checks.add_conditions(certificate.account_authority()?.to_vec());
        }
        create_checks.add_conditions(self.profile_config_checks.clone());

        // 2. A locked owner cannot create.
        match self.locks.check_guarded(&owner_name).await {
            Ok(checks) => create_checks.extend(checks),
            Err(e) => {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "locked",
                )
                .await;
                return Err(e);
            }
        }

        // 3. Policy limits (read live so a runtime config change takes effect; Requirement 11.2).
        let policy = self.live_policy(&mut create_checks).await?;
        let limits = policy.effective(&owner.identity().roles);
        if let Err(e) = limits.check_spec(&spec) {
            self.emit(
                events::PATHWAY_DENIED,
                "",
                &owner_name,
                &spec.backend,
                "policy",
            )
            .await;
            return Err(e);
        }

        // 5. Capability validation (before any side effect).
        let be = match self.backends.get(&spec.backend) {
            Ok(b) => b,
            Err(e) => {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "unknown_backend",
                )
                .await;
                return Err(e);
            }
        };
        let capabilities = be.capabilities();
        if let Err(e) = spec.validate_against(&capabilities) {
            self.emit(
                events::PATHWAY_DENIED,
                "",
                &owner_name,
                &spec.backend,
                "capability",
            )
            .await;
            return Err(e);
        }
        match self
            .admission
            .authorize(
                &spec,
                &capabilities,
                be.as_ref(),
                self.readiness.is_tunnel(),
            )
            .await
        {
            Ok(Some(checks)) => create_checks.extend(checks),
            Ok(None) => {}
            Err(error) => {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "qualification",
                )
                .await;
                return Err(error);
            }
        }

        // 6. Delegated roles must be within (owner.roles ∩ delegatable).
        let owned: HashSet<&String> = owner.identity().roles.iter().collect();
        for r in &req.roles {
            if !owned.contains(r) || !limits.delegatable.contains(r) {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "delegation",
                )
                .await;
                return Err(Error::access_denied(format!(
                    "role '{r}' is not delegatable by this owner"
                )));
            }
        }

        create_checks
            .commit(|mut conditions| async move {
                self.admission.check_time()?;
                let source_deadline = owner.expires_at().min(owner.source_expires_at());
                conditions.push(self.store.deadline_condition(source_deadline).await?);
                self.store.watermark(&conditions).await?;
                let (mut record, mut operation) = if let Some(operation) = existing {
                    let record = self.store.get(&operation.pathway_id).await?;
                    if record.operation_id != operation.id
                        || record.generation != operation.generation
                    {
                        return Err(Error::unavailable(
                            "Pathway creation was superseded by teardown",
                        ));
                    }
                    if operation.phase != Phase::Admitted {
                        self.store.watermark(&conditions).await?;
                        return Ok(record);
                    }
                    conditions.extend(operation.placement.checks.clone());
                    (record, operation)
                } else {
                    let placement = be
                        .placements(&spec)
                        .await?
                        .into_iter()
                        .next()
                        .ok_or_else(|| Error::unavailable("no eligible Pathway host capacity"))?;
                    let now = SystemTime::now();
                    let expires_at = now
                        .checked_add(Duration::from_secs(spec.ttl_secs.max(1)))
                        .ok_or_else(|| Error::bad_parameter("Pathway lifetime overflows"))?
                        .min(source_deadline);
                    let record = Pathway {
                        id: uuid::Uuid::new_v4().to_string(),
                        operation_id: operation_id.to_string(),
                        generation: uuid::Uuid::new_v4().to_string(),
                        owner: owner_name.clone(),
                        backend: spec.backend.clone(),
                        host_id: Some(placement.host_id.clone()),
                        host_binding: placement.host_binding.clone(),
                        status: ComputeStatus::Pending,
                        handle: None,
                        labels: create_labels,
                        spec_digest: spec_digest(&spec)?,
                        connect: None,
                        created_at: now,
                        expires_at,
                    };
                    match self
                        .store
                        .admit(
                            ReservationRequest {
                                pathway: &record,
                                request_hash: &request_hash,
                                spec: &spec,
                                placement: &placement,
                                owner_limit: limits.max_per_owner,
                                cluster_limit: policy.max_total(),
                            },
                            conditions.clone(),
                        )
                        .await?
                    {
                        Admission::Created(operation) => (record, operation),
                        Admission::Existing(operation) => {
                            self.store.watermark(&conditions).await?;
                            return self.store.get(&operation.pathway_id).await;
                        }
                    }
                };
                let id = record.id.clone();
                let owner_key = RuntimeOwnerKey {
                    pathway_id: record.id.clone(),
                    generation: record.generation.clone(),
                };
                self.owners.insert(owner_key, owner.clone());
                // Persist the authoritative policy before credentials or host provisioning.
                // Replays verify the existing row rather than silently replacing it.
                if let Err(error) = self
                    .store
                    .ensure_egress_policy(&record, spec.egress.clone())
                    .await
                {
                    self.fail(&mut record, "egress_policy").await;
                    return Err(error);
                }
                // CAS ownership precedes every external effect, including credential issuance.
                self.store
                    .advance(
                        &mut operation,
                        Phase::CredentialsRequested,
                        Some(&record),
                        conditions.clone(),
                    )
                    .await?;
                let ttl = record
                    .expires_at
                    .duration_since(SystemTime::now())
                    .map_err(|_| {
                        Error::access_denied("Pathway source expired before delegation")
                    })?;
                let creds = match self
                    .delegator
                    .delegate(owner, req.roles, &id, ttl, operation_id, conditions.clone())
                    .await
                {
                    Ok(creds) => creds,
                    Err(error) => {
                        self.fail(&mut record, "delegation").await;
                        return Err(error);
                    }
                };
                self.store
                    .advance(
                        &mut operation,
                        Phase::CredentialsAccepted,
                        Some(&record),
                        conditions.clone(),
                    )
                    .await?;
                spec.identity = Some(InjectedIdentity {
                    cert_pem: creds.cert_pem,
                    key_pem: creds.key_pem,
                    trust: creds.trust,
                    proxy_addr: self.proxy_addr.clone(),
                    proxy_sni: self.proxy_sni.clone(),
                    pathway_id: id.clone(),
                    operation_id: operation_id.to_string(),
                    generation: record.generation.clone(),
                });
                record.status = ComputeStatus::Provisioning;
                self.store
                    .advance(
                        &mut operation,
                        Phase::ProvisionRequested,
                        Some(&record),
                        conditions.clone(),
                    )
                    .await?;
                let egress_record = self.store.egress_policy(&id).await?.0;
                let egress = pw_pathways::EgressPolicySnapshot {
                    revision: egress_record.revision,
                    policy: egress_record.policy,
                    internal_apps: egress_record.internal_apps,
                };
                let provision_release = self
                    .release_phase(
                        operation_id,
                        "provision",
                        "pathway.provision.authorized",
                        RuntimeScope::Provision(&spec, &operation.placement, &egress),
                        &[("pathway", id.clone()), ("backend", record.backend.clone())],
                        conditions.clone(),
                    )
                    .await?;
                let handle = match be
                    .provision_released(
                        &spec,
                        &operation.placement,
                        &egress,
                        &provision_release,
                        self.audit.as_ref(),
                    )
                    .await
                {
                    Ok(handle) => handle,
                    Err(error) => {
                        self.fail(&mut record, "provision").await;
                        return Err(error);
                    }
                };
                // Persist the handle even if its caller lost authority or deletion took ownership.
                operation.handle = Some(handle.clone());
                record.handle = Some(handle.clone());
                if let Err(error) = self
                    .store
                    .advance(&mut operation, Phase::ProvisionAccepted, None, Vec::new())
                    .await
                {
                    self.fail(&mut record, "provision.outcome").await;
                    return Err(error);
                }
                if let Err(error) = self
                    .start_and_wait(&be, &handle, &mut record, &mut operation, &conditions)
                    .await
                {
                    self.fail(&mut record, "readiness").await;
                    return Err(error);
                }
                record.connect = Some(pw_pathways::ConnectInfo {
                    tunnel_key: record.tunnel_key(),
                });
                record.status = ComputeStatus::Ready;
                if let Err(error) = self
                    .store
                    .advance(
                        &mut operation,
                        Phase::Ready,
                        Some(&record),
                        conditions.clone(),
                    )
                    .await
                {
                    self.fail(&mut record, "ready.outcome").await;
                    return Err(error);
                }
                self.store.watermark(&conditions).await?;
                Ok(record)
            })
            .await
    }

    async fn start_and_wait(
        &self,
        be: &Arc<dyn VmBackend>,
        handle: &VmHandle,
        record: &mut Pathway,
        operation: &mut Operation,
        checks: &[pw_backend::Condition],
    ) -> Result<()> {
        self.store
            .advance(
                operation,
                Phase::StartRequested,
                Some(record),
                checks.to_vec(),
            )
            .await?;
        let start_release = self
            .release_phase(
                &operation.id,
                "start",
                "pathway.start.authorized",
                RuntimeScope::Start(handle),
                &[("pathway", record.id.clone())],
                checks.to_vec(),
            )
            .await?;
        be.start_released(handle, &start_release, self.audit.as_ref())
            .await?;
        self.store
            .advance(operation, Phase::Started, Some(record), checks.to_vec())
            .await?;
        self.store
            .advance(
                operation,
                Phase::ReadinessRequested,
                Some(record),
                checks.to_vec(),
            )
            .await?;
        let deadline = Instant::now() + self.readiness_timeout;
        let wait_release = self
            .release_phase(
                &operation.id,
                "wait_ready",
                "pathway.wait_ready.authorized",
                RuntimeScope::WaitReady(handle),
                &[("pathway", record.id.clone())],
                checks.to_vec(),
            )
            .await?;
        be.wait_ready_released(handle, deadline, &wait_release, self.audit.as_ref())
            .await?;
        self.readiness
            .await_ready(&record.tunnel_key(), deadline)
            .await?;
        Ok(())
    }

    pub async fn get(&self, caller: &CertIdentity, id: &str) -> Result<Pathway> {
        let p = match self.store.get(id).await {
            Ok(p) => p,
            Err(_) => return Err(Error::access_denied("pathway not found")),
        };
        let checks = self
            .authorize_action(caller, &p, Action::Read)
            .await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        checks
            .commit(|conditions| {
                let store = self.store.clone();
                async move { store.watermark(&conditions).await.map(|_| ()) }
            })
            .await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        Ok(p)
    }

    /// Release this exact snapshot only after the caller spends its single-read approval
    /// with all the same owner, account, lock, and role predicates as an ordinary read.
    pub async fn get_approved<F>(
        &self, caller: &CertIdentity, id: &str,
        spend: impl FnOnce(AdmissionChecks, [u8; 32]) -> F,
    ) -> Result<Pathway>
    where
        F: Future<Output = Result<()>>,
    {
        let (pathway, revision) = self.store.get_with_revision(id).await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        let policy = self.rbac.check_action(
            &rbac_identity(&caller.identity), ResourceKind::Pathway, Action::Read, &pathway.rbac_labels(),
        ).await.map_err(|_| Error::access_denied("pathway not found"))?;
        let pw_rbac::ActionAdmission::Delegated { mut checks, policy_digest } = policy else {
            return Err(Error::access_denied("read does not require delegated approval"));
        };
        checks.extend(self.locks.check_guarded(&caller.identity.username).await?);
        checks.add_conditions(caller.account_authority()?.to_vec());
        checks.add_conditions(vec![pw_backend::Condition::Revision { key: pathway.key(), revision }]);
        spend(checks, policy_digest).await?;
        Ok(pathway)
    }

    /// Read the accepted policy, not a claim that its host cutover has completed.
    pub async fn get_egress_policy(&self, caller: &CertIdentity, id: &str) -> Result<EgressPolicyView> {
        let (pathway, revision) = self.store.get_with_revision(id).await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        let mut checks = self.authorize_action(caller, &pathway, Action::Read).await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        let (record, policy_revision) = self.store.egress_policy(id).await?;
        if record.generation != pathway.generation || record.owner != pathway.owner {
            return Err(Error::access_denied("egress policy ownership mismatch"));
        }
        checks.add_conditions(vec![
            pw_backend::Condition::Revision { key: pathway.key(), revision },
            pw_backend::Condition::Revision { key: record.key(), revision: policy_revision },
        ]);
        checks.commit(|conditions| async move { self.store.watermark(&conditions).await }).await?;
        Ok(EgressPolicyView { revision: record.revision, policy: record.policy })
    }

    /// Authorize a live tunnel against the persisted owner, labels, state, and revision.
    pub async fn connection_admission(
        &self,
        caller: &CertIdentity,
        id: &str,
    ) -> Result<AdmissionChecks> {
        let (pathway, revision) = self.store.get_with_revision(id).await?;
        if pathway.status != ComputeStatus::Ready || SystemTime::now() >= pathway.expires_at {
            return Err(Error::access_denied(
                "pathway is not available for connections",
            ));
        }
        let mut checks = self
            .authorize_action(caller, &pathway, Action::Read)
            .await?;
        checks.add_conditions(vec![pw_backend::Condition::Revision {
            key: pathway.key(),
            revision,
        }]);
        checks.add_conditions(vec![PathwayStore::no_cleanup(id)]);
        Ok(checks)
    }
    /// Return backend connection metadata after an audit-gated released hook.
    pub async fn connect(
        &self,
        caller: &CertIdentity,
        id: &str,
    ) -> Result<pw_pathways::ConnectInfo> {
        let p = self.get(caller, id).await?;
        let handle = p
            .handle
            .clone()
            .ok_or_else(|| Error::unavailable("pathway has no runtime"))?;
        let be = self.backends.get(&p.backend)?;
        let checks = self.authorize_action(caller, &p, Action::Read).await?;
        checks
            .commit(|conditions| async move {
                let release = self
                    .release_phase(
                        &p.id,
                        "connect_info",
                        "pathway.connect_info.authorized",
                        RuntimeScope::ConnectInfo(&handle),
                        &[("pathway", p.id.clone())],
                        conditions.clone(),
                    )
                    .await?;
                let info = be
                    .connect_info_released(&handle, &release, self.audit.as_ref())
                    .await?;
                self.store.watermark(&conditions).await?;
                Ok(info)
            })
            .await
    }
    /// Return backend status after an audit-gated released hook.
    pub async fn status(&self, caller: &CertIdentity, id: &str) -> Result<ComputeStatus> {
        let p = self.get(caller, id).await?;
        let handle = p
            .handle
            .clone()
            .ok_or_else(|| Error::unavailable("pathway has no runtime"))?;
        let be = self.backends.get(&p.backend)?;
        let checks = self.authorize_action(caller, &p, Action::Read).await?;
        checks
            .commit(|conditions| async move {
                let release = self
                    .release_phase(
                        &p.id,
                        "status",
                        "pathway.status.authorized",
                        RuntimeScope::Status(&handle),
                        &[("pathway", p.id.clone())],
                        conditions.clone(),
                    )
                    .await?;
                let status = be
                    .status_released(&handle, &release, self.audit.as_ref())
                    .await?;
                self.store.watermark(&conditions).await?;
                Ok(status)
            })
            .await
    }
    /// List Pathways visible to `caller` under the current monitored role policy.
    pub async fn list(&self, caller: &CertIdentity) -> Result<Vec<Pathway>> {
        let all = self.store.list().await?;
        let mut visible = Vec::new();
        for p in all {
            let checks = match self.authorize_action(caller, &p, Action::Read).await {
                Ok(checks) => checks,
                Err(Error::AccessDenied(_)) => continue,
                Err(error) => return Err(error),
            };
            checks
                .commit(
                    |conditions| async move { self.store.watermark(&conditions).await.map(|_| ()) },
                )
                .await?;
            visible.push(p);
        }
        Ok(visible)
    }

    /// Delete is replayable after metadata removal; its accepted journal remains authoritative.
    pub async fn delete(&self, caller: &CertIdentity, id: &str, operation_id: &str) -> Result<()> {
        let existing = self.store.operation(operation_id).await?;
        if existing.as_ref().is_some_and(|operation| {
            operation.kind != OperationKind::Delete || operation.pathway_id != id
        }) {
            return Err(Error::access_denied(
                "Pathway operation identity belongs to another mutation",
            ));
        }
        let completed = existing
            .as_ref()
            .is_some_and(|operation| operation.state == OperationState::Committed);
        let mut p = match self.store.get(id).await {
            Ok(pathway) => pathway,
            Err(Error::NotFound(_)) if completed => {
                let operation = existing
                    .as_ref()
                    .ok_or_else(|| Error::internal("completed deletion journal missing"))?;
                Pathway {
                    id: operation.pathway_id.clone(),
                    operation_id: operation.id.clone(),
                    generation: operation.generation.clone(),
                    owner: operation.owner.clone(),
                    backend: operation.spec.backend.clone(),
                    host_id: Some(operation.placement.host_id.clone()),
                    host_binding: operation.placement.host_binding.clone(),
                    status: ComputeStatus::Terminated,
                    handle: operation.handle.clone(),
                    spec_digest: spec_digest(&operation.spec)?,
                    connect: None,
                    labels: operation.spec.labels.clone(),
                    created_at: operation.updated_at,
                    expires_at: operation.updated_at,
                }
            }
            Err(_) => return Err(Error::access_denied("pathway not found")),
        };
        let checks = self
            .authorize_action(caller, &p, Action::Delete)
            .await
            .map_err(|_| Error::access_denied("pathway not found"))?;
        checks
            .commit(|mut conditions| async move {
                conditions.push(self.store.deadline_condition(caller.not_after).await?);
                self.store.watermark(&conditions).await?;
                if completed {
                    return Ok(());
                }
                let mut operation = self.admit_delete(&mut p, operation_id, conditions).await?;
                self.execute_delete(&mut p, &mut operation).await
            })
            .await
    }

    /// Every Pathway across all owners (specs/admin-web-ui; Requirement 5.2). Used by the admin
    /// console, which performs its own `admin`-role gate before calling — so this takes no caller
    /// identity and applies no per-owner filter.
    pub async fn list_all(&self) -> Result<Vec<Pathway>> {
        self.store.list().await
    }

    /// Operator-visible listing excludes only force-hidden records while durable cleanup retains
    /// their reservation and quota.
    pub async fn list_visible(&self) -> Result<Vec<Pathway>> {
        let mut visible = Vec::new();
        for pathway in self.store.list().await? {
            if !self.store.is_force_hidden(&pathway).await? {
                visible.push(pathway);
            }
        }
        Ok(visible)
    }

    /// The caller supplies current administrative authority and an actor-scoped operation identity.
    pub async fn admin_terminate(
        &self,
        id: &str,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<()> {
        self.store.watermark(&checks).await?;
        if let Some(operation) = self.store.operation(operation_id).await? {
            if operation.kind != OperationKind::Delete || operation.pathway_id != id {
                return Err(Error::access_denied(
                    "Pathway operation identity belongs to another mutation",
                ));
            }
            if operation.state == OperationState::Committed {
                return Ok(());
            }
        }
        let mut pathway = self.store.get(id).await?;
        let mut operation = self
            .admit_delete(&mut pathway, operation_id, checks)
            .await?;
        self.execute_delete(&mut pathway, &mut operation).await
    }

    /// Hide a pathway from new administrative listings immediately while retaining its durable
    /// deletion operation, reservation, quota, and cleanup identity until physical absence proof.
    pub async fn admin_force_hide(
        &self,
        id: &str,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<()> {
        self.store.watermark(&checks).await?;
        let mut pathway = self.store.get(id).await?;
        self.prepare_cleanup(&mut pathway, Some(operation_id), checks.clone()).await?;
        self.store.mark_force_hidden(&pathway, checks).await?;
        Ok(())
    }
    /// Operator status for both durable cleanup queues. This does not alter lifecycle state.
    pub async fn admin_cleanup_status(&self, id: &str) -> Result<Vec<CleanupStatus>> {
        let pathway = self.store.get(id).await?;
        Ok(vec![
            self.store.cleanup_status(CleanupQueue::Destroy, &pathway).await?,
            self.store.cleanup_status(CleanupQueue::Recovery, &pathway).await?,
        ])
    }

    pub async fn admin_cleanup_status_all(&self) -> Result<Vec<CleanupStatus>> {
        let mut statuses = Vec::new();
        for pathway in self.store.list().await? {
            statuses.extend(self.admin_cleanup_status(&pathway.id).await?);
        }
        Ok(statuses)
    }

    /// Explicitly reopen only the selected quarantined cleanup ownership. Quota and authority
    /// remain untouched; the generation-bound CAS rejects stale or completed work.
    pub async fn admin_retry_cleanup(
        &self, id: &str, queue: &str, expected_revision: &str,
        operation_id: &str, actor: &str, mut checks: Vec<pw_backend::Condition>,
    ) -> Result<CleanupStatus> {
        if checks.is_empty() {
            return Err(Error::access_denied("cleanup retry requires accepted administrator authority"));
        }
        let (pathway, revision) = self.store.get_with_revision(id).await?;
        checks.push(pw_backend::Condition::Revision { key: pathway.key(), revision });
        let queue = match queue {
            "destroy" => CleanupQueue::Destroy,
            "recovery" => CleanupQueue::Recovery,
            _ => return Err(Error::bad_parameter("invalid cleanup queue")),
        };
        self.store.retry_cleanup(queue, &pathway, expected_revision, operation_id, actor, checks).await
    }


    // --- background maintenance (reaper, lock enforcement, reconcile) -------------------------

    /// System cleanup resumes the existing deletion identity rather than inventing a new attempt
    /// owner on every maintenance pass.
    async fn teardown(
        &self,
        pathway: &mut Pathway,
        reason: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<()> {
        let mut current = self.store.get(&pathway.id).await?;
        if current.generation != pathway.generation || current.owner != pathway.owner {
            return Err(Error::access_denied("cleanup generation changed"));
        }
        current.handle = current.handle.or_else(|| pathway.handle.clone());
        *pathway = current;
        let pending = self.store.pending_cleanup(pathway).await?;
        let active = self.store.operation(&pathway.operation_id).await?;
        let operation_id = match active {
            Some(operation) if operation.kind == OperationKind::Delete => operation.id,
            _ => pending.map_or_else(
                || format!("cleanup:{}:{}", pathway.id, pathway.generation),
                |intent| intent.operation_id,
            ),
        };
        let mut operation = self.admit_delete(pathway, &operation_id, checks).await?;
        self.execute_delete(pathway, &mut operation).await?;
        self.emit(
            events::PATHWAY_TERMINATED,
            &pathway.id,
            &pathway.owner,
            &pathway.backend,
            reason,
        )
        .await;
        Ok(())
    }

    async fn safety_cleanup(
        &self,
        pathway: &Pathway,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<()> {
        let Some(handle) = self.store.allocation_handle(pathway).await? else {
            return Ok(());
        };
        self.store
            .stage_cleanup(pathway, operation_id, &handle, checks)
            .await?;
        tokio::time::timeout(
            Duration::from_secs(15),
            self.backends
                .get(&pathway.backend)?
                .destroy(&handle),
        )
        .await
        .map_err(|_| Error::unavailable("destroy deadline elapsed"))??;
        self.store.acknowledge_staged_cleanup(operation_id).await
    }

    async fn admit_delete(
        &self,
        pathway: &mut Pathway,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<Operation> {
        match self
            .store
            .begin_delete(pathway, operation_id, checks.clone())
            .await
        {
            Ok(operation) => Ok(operation),
            Err(error @ Error::Unavailable(_)) => {
                let _ = self.safety_cleanup(pathway, operation_id, checks).await;
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    async fn execute_delete(&self, pathway: &mut Pathway, operation: &mut Operation) -> Result<()> {
        if operation.state == OperationState::Committed {
            return Ok(());
        }
        if operation.phase != Phase::DestroyAcknowledged {
            let handle = match self.store.allocation_handle(pathway).await {
                Ok(handle) => handle,
                Err(error) => {
                    pathway.status = ComputeStatus::Failed;
                    self.store
                        .advance(operation, Phase::CleanupPending, Some(pathway), Vec::new())
                        .await?;
                    return Err(error);
                }
            };
            pathway.status = ComputeStatus::Terminating;
            pathway.handle = handle.clone();
            operation.handle = handle.clone();
            if let Err(error) = self
                .store
                .advance(
                    operation,
                    Phase::DestroyRequested,
                    Some(pathway),
                    Vec::new(),
                )
                .await
            {
                if matches!(error, Error::Unavailable(_)) {
                    let _ = self
                        .safety_cleanup(pathway, &operation.id, Vec::new())
                        .await;
                }
                return Err(error);
            }
            if let Some(handle) = handle {
                let backend = self.backends.get(&pathway.backend)?;
                if let Err(error) = tokio::time::timeout(
                    Duration::from_secs(15),
                    backend.destroy(&handle),
                )
                .await
                .map_err(|_| Error::unavailable("destroy deadline elapsed"))
                .and_then(|result| result)
                {
                    pathway.status = ComputeStatus::Failed;
                    self.store
                        .advance(operation, Phase::CleanupPending, Some(pathway), Vec::new())
                        .await?;
                    return Err(error);
                }
            }
            self.store
                .advance(
                    operation,
                    Phase::DestroyAcknowledged,
                    Some(pathway),
                    Vec::new(),
                )
                .await?;
        }
        let result = self.store.finish_delete(operation, pathway).await;
        if result.is_ok() {
            self.owners.remove(&RuntimeOwnerKey {
                pathway_id: pathway.id.clone(),
                generation: pathway.generation.clone(),
            });
        }
        result
    }

}

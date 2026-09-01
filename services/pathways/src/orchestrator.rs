//! The Pathways orchestrator: the backend-agnostic lifecycle core (design.md §3.1; Requirements 1,
//! 6, 9, 11, 13).

use crate::policy::PathwayPolicy;
use crate::readiness::ReadinessProbe;
use crate::record::{Pathway, PathwayStore, OWNER_LABEL};
use pw_audit::{events, AuditEvent, Log};
use pw_errs::{Error, Result};
use pw_identity::CertIdentity;
use pw_locks::LockStore;
use pw_pathways::{
    can_transition, BackendRegistry, ComputeStatus, Delegator, InjectedIdentity, PathwaySpec,
    VmBackend, VmHandle,
};
use pw_rbac::{Action, Checker, Labels, ResourceKind};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// A create request: the backend-agnostic spec plus the roles to delegate into the Pathway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateReq {
    pub spec: PathwaySpec,
    #[serde(default)]
    pub roles: Vec<String>,
}

/// Construction dependencies for the [`Orchestrator`].
pub struct OrchestratorDeps {
    pub backends: BackendRegistry,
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

/// The orchestration core. Backend-agnostic: every backend (mock, Firecracker, remote) is driven
/// through the identical lifecycle.
pub struct Orchestrator {
    backends: BackendRegistry,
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
}

fn is_admin(id: &CertIdentity) -> bool {
    id.identity.roles.iter().any(|r| r == "admin")
}

/// Inject a synthetic `username` trait so RBAC selectors like `owner: {{internal.username}}` resolve
/// against the caller's certificate subject CN.
fn rbac_identity(id: &CertIdentity) -> pw_identity::Identity {
    let mut ident = id.identity.clone();
    ident
        .traits
        .entry("username".to_string())
        .or_insert_with(|| vec![id.identity.username.clone()]);
    ident
}

fn spec_digest(spec: &PathwaySpec) -> String {
    match serde_json::to_vec(spec) {
        Ok(bytes) => {
            let mut h = DefaultHasher::new();
            bytes.hash(&mut h);
            format!("{:016x}", h.finish())
        }
        Err(_) => "0".to_string(),
    }
}

impl Orchestrator {
    pub fn new(deps: OrchestratorDeps) -> Self {
        Orchestrator {
            backends: deps.backends,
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
        }
    }

    /// The effective Pathways policy for this decision. Reads the live config snapshot when a
    /// [`ConfigHandle`](pw_config::ConfigHandle) is wired (so runtime limit changes take effect);
    /// otherwise falls back to the static policy built at construction.
    fn live_policy(&self) -> Result<PathwayPolicy> {
        if let Some(cfg) = &self.config {
            if let Some(pw) = cfg.snapshot().pathways.as_ref() {
                return PathwayPolicy::from_config(pw);
            }
        }
        Ok(self.policy.clone())
    }

    /// Access to the registered backends (used by the reconcile/reaper loops).
    pub fn backends(&self) -> &BackendRegistry {
        &self.backends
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

    /// Validate and persist a status transition (Requirement 6.5). A no-op (same status) is allowed.
    async fn set_status(&self, p: &mut Pathway, to: ComputeStatus) -> Result<()> {
        if p.status == to {
            return Ok(());
        }
        if !can_transition(p.status, to) {
            return Err(Error::internal(format!(
                "invalid pathway transition {:?} -> {:?}",
                p.status, to
            )));
        }
        p.status = to;
        self.store.put(p).await
    }

    /// Best-effort teardown + mark `Failed` (Requirements 1.5, 6.4).
    async fn fail(&self, p: &mut Pathway, be: &Arc<dyn VmBackend>, reason: &str) {
        if let Some(handle) = p.handle.clone() {
            let _ = be.destroy(&handle).await;
        }
        let _ = self.set_status(p, ComputeStatus::Failed).await;
        self.emit(events::PATHWAY_FAILED, &p.id, &p.owner, &p.backend, reason)
            .await;
    }

    /// Whether `caller` may perform `action` on `p` (owner-scoped, with admin bypass).
    fn authorize_action(&self, caller: &CertIdentity, p: &Pathway, action: Action) -> Result<()> {
        if is_admin(caller) {
            return Ok(());
        }
        self.rbac.check_access(
            &rbac_identity(caller),
            ResourceKind::Pathway,
            action,
            &p.rbac_labels(),
        )
    }

    /// Create a Pathway, returning only once it is `Ready` (or after a fail-closed error).
    pub async fn create(&self, owner: &CertIdentity, req: CreateReq) -> Result<Pathway> {
        let mut spec = req.spec;
        if spec.backend.is_empty() {
            spec.backend = self.default_backend.clone().ok_or_else(|| {
                Error::bad_parameter("no backend specified and no default configured")
            })?;
        }
        let owner_name = owner.identity.username.clone();

        // 1. Authorize (deny-by-default, owner-scoped).
        let mut create_labels: Labels = spec.labels.clone();
        create_labels.insert(OWNER_LABEL.to_string(), owner_name.clone());
        if let Err(e) = self.rbac.check_access(
            &rbac_identity(owner),
            ResourceKind::Pathway,
            Action::Create,
            &create_labels,
        ) {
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

        // 2. A locked owner cannot create.
        if let Err(e) = self.locks.check(&owner_name).await {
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

        // 3. Policy limits (read live so a runtime config change takes effect; Requirement 11.2).
        let policy = self.live_policy()?;
        let limits = policy.effective(&owner.identity.roles);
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

        // 4. Quota (per-owner and cluster-wide).
        if let Some(max) = limits.max_per_owner {
            if self.store.count_owner_live(&owner_name).await? >= max as usize {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "owner_quota",
                )
                .await;
                return Err(Error::access_denied("per-owner Pathway quota reached"));
            }
        }
        if let Some(max) = policy.max_total() {
            if self.store.count_live().await? >= max as usize {
                self.emit(
                    events::PATHWAY_DENIED,
                    "",
                    &owner_name,
                    &spec.backend,
                    "cluster_quota",
                )
                .await;
                return Err(Error::unavailable("cluster Pathway quota reached"));
            }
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
        if let Err(e) = spec.validate_against(&be.capabilities()) {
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

        // 6. Delegated roles must be within (owner.roles ∩ delegatable).
        let owned: HashSet<&String> = owner.identity.roles.iter().collect();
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

        // 7. Mint the delegated identity (no static secrets).
        let id = uuid::Uuid::new_v4().to_string();
        let ttl = Duration::from_secs(spec.ttl_secs.max(1));
        let creds = self
            .delegator
            .delegate(owner, req.roles.clone(), &id, ttl)
            .await?;
        spec.identity = Some(InjectedIdentity {
            cert_pem: creds.cert_pem,
            key_pem: creds.key_pem,
            ca_pem: creds.ca_pem,
            proxy_addr: self.proxy_addr.clone(),
            proxy_sni: self.proxy_sni.clone(),
            pathway_id: id.clone(),
        });

        // 8. Persist Pending.
        let now = SystemTime::now();
        let mut record = Pathway {
            id: id.clone(),
            owner: owner_name.clone(),
            backend: spec.backend.clone(),
            host_id: None,
            status: ComputeStatus::Pending,
            handle: None,
            spec_digest: spec_digest(&spec),
            connect: None,
            labels: spec.labels.clone(),
            created_at: now,
            expires_at: now + ttl,
        };
        self.store.put(&record).await?;
        self.emit(
            events::PATHWAY_CREATED,
            &id,
            &owner_name,
            &record.backend,
            "pending",
        )
        .await;

        // 9. Provision.
        self.set_status(&mut record, ComputeStatus::Provisioning)
            .await?;
        let handle = match be.provision(&spec).await {
            Ok(h) => h,
            Err(e) => {
                self.fail(&mut record, &be, "provision").await;
                return Err(e);
            }
        };
        record.handle = Some(handle.clone());
        // Remote backends encode the chosen host as `host_id::inner`; record it for the API + audit.
        record.host_id = handle.0.split_once("::").map(|(h, _)| h.to_string());
        self.store.put(&record).await?;

        // 10. Start + compose readiness (boot liveness AND tunnel registration).
        if let Err(e) = self.start_and_wait(&be, &handle, &mut record).await {
            self.fail(&mut record, &be, "readiness").await;
            return Err(e);
        }

        // 11. Ready. The canonical tunnel key is orchestrator-determined (what the in-VM agent
        // registers under and the proxy routes to), not whatever the backend reports.
        record.connect = Some(pw_pathways::ConnectInfo {
            tunnel_key: record.tunnel_key(),
        });
        self.set_status(&mut record, ComputeStatus::Ready).await?;
        self.emit(
            events::PATHWAY_READY,
            &id,
            &owner_name,
            &record.backend,
            "ready",
        )
        .await;
        Ok(record)
    }

    async fn start_and_wait(
        &self,
        be: &Arc<dyn VmBackend>,
        handle: &VmHandle,
        record: &mut Pathway,
    ) -> Result<()> {
        be.start(handle).await?;
        let deadline = Instant::now() + self.readiness_timeout;
        be.wait_ready(handle, deadline).await?;
        // Composed readiness: also await the in-VM agent registering its tunnel.
        self.readiness
            .await_ready(&record.tunnel_key(), deadline)
            .await?;
        Ok(())
    }

    /// Fetch a Pathway. Non-owners (and non-admins) get a generic denial with no existence disclosure
    /// (Requirement 1.6).
    pub async fn get(&self, caller: &CertIdentity, id: &str) -> Result<Pathway> {
        let p = match self.store.get(id).await {
            Ok(p) => p,
            Err(_) => {
                if is_admin(caller) {
                    return Err(Error::not_found(format!("pathway {id}")));
                }
                return Err(Error::access_denied("pathway not found"));
            }
        };
        match self.authorize_action(caller, &p, Action::Read) {
            Ok(()) => Ok(p),
            Err(_) => Err(Error::access_denied("pathway not found")),
        }
    }

    /// List Pathways visible to `caller` (owner-scoped; admin sees all).
    pub async fn list(&self, caller: &CertIdentity) -> Result<Vec<Pathway>> {
        let all = self.store.list().await?;
        if is_admin(caller) {
            return Ok(all);
        }
        let me = &caller.identity.username;
        Ok(all.into_iter().filter(|p| &p.owner == me).collect())
    }

    /// Delete a Pathway: tear down then remove the record. On teardown failure, keep the record and
    /// surface `Failed` (Requirement 12.5).
    pub async fn delete(&self, caller: &CertIdentity, id: &str) -> Result<()> {
        let mut p = match self.store.get(id).await {
            Ok(p) => p,
            Err(_) => return Err(Error::access_denied("pathway not found")),
        };
        self.authorize_action(caller, &p, Action::Delete)
            .map_err(|_| Error::access_denied("pathway not found"))?;

        let be = self.backends.get(&p.backend)?;
        self.set_status(&mut p, ComputeStatus::Terminating).await?;
        if let Some(handle) = p.handle.clone() {
            if let Err(e) = be.destroy(&handle).await {
                let _ = self.set_status(&mut p, ComputeStatus::Failed).await;
                self.emit(
                    events::PATHWAY_FAILED,
                    &p.id,
                    &p.owner,
                    &p.backend,
                    "teardown",
                )
                .await;
                return Err(e);
            }
        }
        self.delete_record(id).await?;
        self.emit(
            events::PATHWAY_TERMINATED,
            id,
            &p.owner,
            &p.backend,
            "deleted",
        )
        .await;
        Ok(())
    }

    /// Every Pathway across all owners (specs/admin-web-ui; Requirement 5.2). Used by the admin
    /// console, which performs its own `admin`-role gate before calling — so this takes no caller
    /// identity and applies no per-owner filter.
    pub async fn list_all(&self) -> Result<Vec<Pathway>> {
        self.store.list().await
    }

    /// Admin-initiated teardown of any Pathway by id (specs/admin-web-ui; Requirement 5.4). Reuses
    /// the same system teardown path as the background loops (transition to `Terminating`, destroy
    /// the runtime, delete the record, emit `pathway.terminated`); on teardown failure the record is
    /// kept as `Failed`. The caller (admin console) is responsible for the `admin`-role check.
    pub async fn admin_terminate(&self, id: &str) -> Result<()> {
        let mut p = self.store.get(id).await?;
        self.teardown(&mut p, "admin").await
    }

    /// Delete a record, tolerating a concurrent reaper/lock-loop having already removed it (a
    /// `NotFound` race is a success, not an error).
    async fn delete_record(&self, id: &str) -> Result<()> {
        match self.store.delete(id).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    // --- background maintenance (reaper, lock enforcement, reconcile) -------------------------

    /// System-initiated teardown (no caller identity). Reclaims the runtime then deletes the record;
    /// on teardown failure the record is kept as `Failed` so the next pass retries (Requirement 12.5).
    async fn teardown(&self, p: &mut Pathway, reason: &str) -> Result<()> {
        let be = self.backends.get(&p.backend)?;
        let _ = self.set_status(p, ComputeStatus::Terminating).await;
        if let Some(handle) = p.handle.clone() {
            if let Err(e) = be.destroy(&handle).await {
                let _ = self.set_status(p, ComputeStatus::Failed).await;
                self.emit(
                    events::PATHWAY_FAILED,
                    &p.id,
                    &p.owner,
                    &p.backend,
                    "teardown",
                )
                .await;
                return Err(e);
            }
        }
        self.delete_record(&p.id).await?;
        self.emit(
            events::PATHWAY_TERMINATED,
            &p.id,
            &p.owner,
            &p.backend,
            reason,
        )
        .await;
        Ok(())
    }

    /// Reaper: tear down expired `Ready` Pathways and reclaim `Failed` ones (Requirement 12.1, 12.2).
    pub async fn reap_once(&self) -> Result<()> {
        let now = SystemTime::now();
        for mut p in self.store.list().await? {
            match p.status {
                ComputeStatus::Ready if now >= p.expires_at => {
                    let _ = self.teardown(&mut p, "expired").await;
                }
                ComputeStatus::Failed => {
                    let _ = self.teardown(&mut p, "reclaim_failed").await;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Lock enforcement: tear down live Pathways whose owner has an **active** lock (Requirement
    /// 12.3). A transient lock-store outage is *not* treated as a lock (we do not tear down on a blip).
    pub async fn enforce_locks_once(&self) -> Result<()> {
        for mut p in self.store.list().await? {
            if p.status != ComputeStatus::Ready {
                continue;
            }
            if let Err(Error::AccessDenied(_)) = self.locks.check(&p.owner).await {
                let _ = self.teardown(&mut p, "lock").await;
            }
        }
        Ok(())
    }

    /// Reconcile: compare persisted `Ready` Pathways against live backend runtimes; tear down any the
    /// backend reports as `Failed`/gone (Requirement 12.6, 5.8).
    pub async fn reconcile_once(&self) -> Result<()> {
        for mut p in self.store.list().await? {
            if p.status != ComputeStatus::Ready {
                continue;
            }
            let Some(handle) = p.handle.clone() else {
                continue;
            };
            let Ok(be) = self.backends.get(&p.backend) else {
                continue;
            };
            if let Ok(ComputeStatus::Failed) = be.status(&handle).await {
                let _ = self.teardown(&mut p, "reconcile_orphan").await;
            }
        }
        Ok(())
    }

    /// One full maintenance pass (reap → enforce locks → reconcile).
    pub async fn maintain_once(&self) -> Result<()> {
        self.reap_once().await?;
        self.enforce_locks_once().await?;
        self.reconcile_once().await?;
        Ok(())
    }
}

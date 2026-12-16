//! Orchestrator lifecycle integration tests against the in-process Mock backend (Task 8.5;
//! Requirements 1, 2.4, 6.4, 11.2, 11.4).
//!
//! This entire file is test-only: it is declared `#[cfg(test)]` in `lib.rs` and gated below.
#![cfg(test)]
use crate::orchestrator::{CreateReq, Orchestrator, OrchestratorDeps};
use crate::policy::PathwayPolicy;
use crate::readiness::{ImmediateReadiness, NeverReady, ReadinessProbe};
use crate::record::{PathwayStore, RuntimeAuthorityRecord, RUNTIME_AUTHORITY_PREFIX, RECOVERY_QUARANTINE_PREFIX};
use async_trait::async_trait;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};

/// The error of a `Result` a test requires to have failed, without panicking.
///
/// The crate denies `clippy::unwrap_used`, which covers `unwrap_err`, so a test that asserts a
/// failure returns the error through `?` instead and reports an unexpected success as a test
/// failure rather than a panic.
trait ErrOrFail<T> {
    fn err_or_fail(self) -> Result<pw_errs::Error, Box<dyn std::error::Error + Send + Sync>>;
}

impl<T: std::fmt::Debug> ErrOrFail<T> for Result<T, pw_errs::Error> {
    fn err_or_fail(self) -> Result<pw_errs::Error, Box<dyn std::error::Error + Send + Sync>> {
        match self {
            Err(e) => Ok(e),
            Ok(value) => Err(format!("expected an error, got Ok({value:?})").into()),
        }
    }
}
use pw_backend::{Backend, Batch, BatchReceipt, Item, MemoryBackend};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_config::{PathwayLimitsConfig, PathwaysConfig};
use pw_credentials::{CredentialAuthority, CredentialAuthorityDeps, TtlCaps};
use pw_federation::TrustStore;
use pw_identity::{AuthContext, CertIdentity, Identity};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_pathways::{
    AbsenceProof, InventoryEntry, InventoryPage, InventoryState, RecoveryRequest, RuntimeRecovery,
    BackendRegistry, ComputeStatus, EgressPolicy, ImageSource, MockBackend, MockControls,
    NetworkMode, PathwaySpec, VmBackend,
};
use pw_rbac::{Action, BackendRoleStore, LabelSelector, ResourceKind, Role, RoleStore, Rule};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A backend-bound audit sink with failed acceptance writes but readable durable evidence.
/// Staging remains available so restrictive state can survive incomplete audit acceptance.
struct ToggleAudit {
    inner: BackendLog,
    failed: AtomicBool,
    admission_barrier: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    pathway_writes: AtomicUsize,
    lose_admission_reply: AtomicBool,
    lose_delete_reply: AtomicBool,
    conflict_status_release: AtomicBool,
}

impl ToggleAudit {
    fn new(backend: Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner: BackendLog::new(backend),
            failed: AtomicBool::new(false),
            admission_barrier: Mutex::new(None),
            pathway_writes: AtomicUsize::new(0),
            lose_admission_reply: AtomicBool::new(false),
            lose_delete_reply: AtomicBool::new(false),
            conflict_status_release: AtomicBool::new(false),
        })
    }

    fn fail(&self) {
        self.failed.store(true, Ordering::SeqCst);
    }
    fn conflict_next_status_release(&self) {
        self.conflict_status_release.store(true, Ordering::SeqCst);
    }
}

fn audit_down() -> pw_errs::Error {
    pw_errs::Error::unavailable("test audit sink unavailable")
}

#[async_trait]
impl Log for ToggleAudit {
    async fn emit(&self, event: AuditEvent) -> pw_errs::Result<AuditReceipt> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(audit_down());
        }
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> pw_errs::Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> pw_errs::Result<AuditReceipt> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(audit_down());
        }
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> pw_errs::Result<AuditReceipt> {
        if self.failed.load(Ordering::SeqCst) {
            return Err(audit_down());
        }
        if self
            .conflict_status_release
            .swap(false, Ordering::SeqCst)
            && intent.event.kind == "pathway.status.authorized"
        {
            return Err(pw_errs::Error::already_exists(
                "concurrent lifecycle transition",
            ));
        }
        let pathway_put = batch.writes.iter().any(|mutation| {
            matches!(mutation,
            pw_backend::Mutation::Put(item) if item.key.starts_with(crate::record::PATHWAY_PREFIX))
        });
        let pathway_delete = batch.writes.iter().any(|mutation| matches!(mutation,
            pw_backend::Mutation::Delete { key, .. } if key.starts_with(crate::record::PATHWAY_PREFIX)));
        if pathway_put {
            let barrier = self
                .admission_barrier
                .lock()
                .map_err(|_| pw_errs::Error::internal("fixture barrier mutex poisoned"))?
                .clone();
            if let Some(barrier) = barrier {
                if self.pathway_writes.fetch_add(1, Ordering::SeqCst) < 2 {
                    barrier.wait().await;
                }
            }
        }
        let receipt = self.inner.commit(intent, batch).await?;
        if (pathway_put && self.lose_admission_reply.swap(false, Ordering::SeqCst))
            || (pathway_delete && self.lose_delete_reply.swap(false, Ordering::SeqCst))
        {
            return Err(pw_errs::Error::unavailable(
                "committed Pathway response lost",
            ));
        }
        Ok(receipt)
    }
    async fn check_release(&self, release: &ReleaseRef) -> pw_errs::Result<AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> pw_errs::Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

#[derive(Clone, Copy)]
enum RecoveryFixture {
    None,
    Invalid,
    Blocked,
    Quarantined,
}

struct CountingBackend {
    inner: MockBackend,
    recovery_fixture: RecoveryFixture,
    status_calls: AtomicUsize,
    destroy_calls: AtomicUsize,
    fail_after_provision: Mutex<Option<Arc<ToggleAudit>>>,
    last_handle: Mutex<Option<pw_pathways::VmHandle>>,
    provision_calls: AtomicUsize,
    lose_provision_response: AtomicBool,
    host_capacity: AtomicU32,
    start_calls: AtomicUsize,
    hold_start: AtomicBool,
    hold_readiness: AtomicBool,
    hold_destroy: AtomicBool,
    effect_entered: tokio::sync::Notify,
    effect_continue: tokio::sync::Notify,
}

impl CountingBackend {
    fn new(controls: MockControls) -> Arc<Self> {
        Self::named("mock", controls, RecoveryFixture::None)
    }

    fn named(name: &str, controls: MockControls, recovery_fixture: RecoveryFixture) -> Arc<Self> {
        Arc::new(Self {
            inner: MockBackend::with_controls(name, controls),
            recovery_fixture,
            status_calls: AtomicUsize::new(0),
            destroy_calls: AtomicUsize::new(0),
            fail_after_provision: Mutex::new(None),
            last_handle: Mutex::new(None),
            provision_calls: AtomicUsize::new(0),
            lose_provision_response: AtomicBool::new(false),
            host_capacity: AtomicU32::new(0),
            start_calls: AtomicUsize::new(0),
            hold_start: AtomicBool::new(false),
            hold_readiness: AtomicBool::new(false),
            hold_destroy: AtomicBool::new(false),
            effect_entered: tokio::sync::Notify::new(),
            effect_continue: tokio::sync::Notify::new(),
        })
    }
    fn fail_after_provision(&self, audit: Arc<ToggleAudit>) -> pw_errs::Result<()> {
        *self
            .fail_after_provision
            .lock()
            .map_err(|_| pw_errs::Error::internal("fixture mutex poisoned"))? = Some(audit);
        Ok(())
    }
}

#[async_trait]
impl VmBackend for CountingBackend {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn capabilities(&self) -> pw_pathways::Capabilities {
        self.inner.capabilities()
    }
    fn recovery(&self) -> Option<&dyn RuntimeRecovery> {
        (!matches!(self.recovery_fixture, RecoveryFixture::None)).then_some(self)
    }
    async fn placements(
        &self,
        _spec: &PathwaySpec,
    ) -> pw_errs::Result<Vec<pw_pathways::Placement>> {
        Ok(vec![pw_pathways::Placement {
            host_id: "local".into(),
            capacity: self.host_capacity.load(Ordering::SeqCst),
            checks: Vec::new(),
            host_binding: None,
        }])
    }
    async fn provision(&self, spec: &PathwaySpec) -> pw_errs::Result<pw_pathways::VmHandle> {
        self.provision_calls.fetch_add(1, Ordering::SeqCst);
        let handle = self.inner.provision(spec).await?;
        *self
            .last_handle
            .lock()
            .map_err(|_| pw_errs::Error::internal("fixture mutex poisoned"))? =
            Some(handle.clone());
        if let Some(audit) = self
            .fail_after_provision
            .lock()
            .map_err(|_| pw_errs::Error::internal("fixture mutex poisoned"))?
            .as_ref()
        {
            audit.fail();
        }
        if self.lose_provision_response.load(Ordering::SeqCst) {
            return Err(pw_errs::Error::unavailable(
                "allocated runtime response lost",
            ));
        }
        Ok(handle)
    }
    async fn start(&self, handle: &pw_pathways::VmHandle) -> pw_errs::Result<()> {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.start(handle).await?;
        if self.hold_start.load(Ordering::SeqCst) {
            self.effect_entered.notify_one();
            self.effect_continue.notified().await;
        }
        Ok(())
    }
    async fn wait_ready(
        &self,
        handle: &pw_pathways::VmHandle,
        deadline: Instant,
    ) -> pw_errs::Result<()> {
        self.inner.wait_ready(handle, deadline).await?;
        if self.hold_readiness.load(Ordering::SeqCst) {
            self.effect_entered.notify_one();
            self.effect_continue.notified().await;
        }
        Ok(())
    }
    async fn connect_info(
        &self,
        handle: &pw_pathways::VmHandle,
    ) -> pw_errs::Result<pw_pathways::ConnectInfo> {
        self.inner.connect_info(handle).await
    }
    async fn status(&self, handle: &pw_pathways::VmHandle) -> pw_errs::Result<ComputeStatus> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.status(handle).await
    }
    async fn destroy(&self, handle: &pw_pathways::VmHandle) -> pw_errs::Result<()> {
        self.destroy_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.destroy(handle).await?;
        if self.hold_destroy.load(Ordering::SeqCst) {
            self.effect_entered.notify_one();
            self.effect_continue.notified().await;
        }
        Ok(())
    }
}
#[async_trait]
impl RuntimeRecovery for CountingBackend {
    async fn inventory(&self, _cursor: Option<&str>) -> pw_errs::Result<InventoryPage> {
        match self.recovery_fixture {
            RecoveryFixture::None => Err(pw_errs::Error::unavailable("recovery disabled")),
            RecoveryFixture::Invalid => Ok(InventoryPage {
                entries: vec![InventoryEntry {
                    resource_id: "unattributed".into(),
                    identity: None,
                    previous_host: None,
                    state: InventoryState::Present,
                }],
                next: None,
                recovery_required: false,
            }),
            RecoveryFixture::Blocked => std::future::pending().await,
            RecoveryFixture::Quarantined => Ok(InventoryPage {
                entries: vec![InventoryEntry {
                    resource_id: "quarantined".into(),
                    identity: None,
                    previous_host: None,
                    state: InventoryState::Quarantined { reason: "fixture".into() },
                }],
                next: None,
                recovery_required: true,
            }),
        }
    }

    async fn recover(&self, _request: &RecoveryRequest) -> pw_errs::Result<AbsenceProof> {
        Err(pw_errs::Error::unavailable("inventory-only fixture cannot establish absence"))
    }
}

fn owner(name: &str, roles: &[&str]) -> CertIdentity {
    CertIdentity {
        identity: Identity {
            username: name.into(),
            roles: roles.iter().map(|s| s.to_string()).collect(),
            traits: Default::default(),
            mfa_verified: false,
        },
        cluster: "test".into(),
        renewable: false,
        bot_name: None,
        host_binding: None,
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        not_after: SystemTime::now() + Duration::from_secs(3600),
        subject_authority: vec![pw_backend::Condition::Absent {
            key: pw_locks::revocation::subject_key(name),
        }],
    }
}

/// A role granting Pathway create/read/delete scoped to the owner label.
fn pathway_user_role() -> Role {
    Role {
        name: "pathway-user".into(),
        allow: vec![Rule {
            resources: vec![ResourceKind::Pathway],
            actions: vec![Action::Create, Action::Read, Action::Write, Action::Delete, Action::List],
            labels: LabelSelector({
                let mut m = BTreeMap::new();
                m.insert("owner".into(), "{{internal.username}}".into());
                m
            }),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    }
}

fn config() -> PathwaysConfig {
    let mut role_limits = BTreeMap::new();
    role_limits.insert(
        "pathway-user".to_string(),
        PathwayLimitsConfig {
            backends: vec!["mock".into()],
            max_vcpus: 4,
            max_mem_mib: 4096,
            max_disk_mib: 0,
            max_per_owner: 2,
            egress_modes: vec!["unrestricted".into(), "restricted".into()],
            delegatable_roles: vec!["viewer".into()],
        },
    );
    PathwaysConfig {
        enabled: true,
        default_backend: Some("mock".into()),
        max_total: Some(10),
        role_limits,
        ..Default::default()
    }
}
struct Harness {
    orch: Orchestrator,
    backend: Arc<dyn Backend>,
    locks: Arc<BackendLockStore>,
    audit: Arc<dyn Log>,
    mock: Arc<CountingBackend>,
    ca: Arc<CertAuthority>,
}

async fn owner_context(ca: &dyn Issuer, owner: &CertIdentity) -> TestResult<AuthContext> {
    let pair = ca
        .issue_tls(TlsCertReq {
            operation_id: format!(
                "pathway-owner-{}-{}",
                owner.identity.username,
                uuid::Uuid::new_v4()
            ),
            actor: "test".into(),
            username: owner.identity.username.clone(),
            roles: owner.identity.roles.clone(),
            traits: owner.identity.traits.clone(),
            cluster: owner.cluster.clone(),
            ttl: Duration::from_secs(3600),
            expires: Some(owner.not_after),
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: None,
            route_to_database: None,
            route_to_cluster: None,
            bot_instance: None,
            host_binding: None,
            generation: None,
            mfa_verified: owner.identity.mfa_verified,
            checks: Vec::new(),
        })
        .await?;
    Ok(pw_test_support::certificate_transport(ca, &pair)
        .await?
        .auth_context()
        .ok_or("TLS transport did not produce AuthContext")?
        .clone())
}

async fn test_ca(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> TestResult<Arc<CertAuthority>> {
    Ok(Arc::new(
        CertAuthority::load_or_init("test", Encryptor::from_master(b"k")?, backend, audit).await?,
    ))
}

async fn build(controls: MockControls, readiness: Arc<dyn ReadinessProbe>) -> TestResult<Harness> {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    build_with_audit(backend, audit, controls, readiness).await
}

async fn build_with_audit(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    controls: MockControls,
    readiness: Arc<dyn ReadinessProbe>,
) -> TestResult<Harness> {
    build_with_fence(
        backend,
        audit,
        CountingBackend::new(controls),
        readiness,
        Vec::new(),
        config(),
    )
    .await
}

async fn build_with_fence(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    mock: Arc<CountingBackend>,
    readiness: Arc<dyn ReadinessProbe>,
    profile_config_checks: Vec<pw_backend::Condition>,
    policy: PathwaysConfig,
) -> TestResult<Harness> {
    build_with_recovery(backend, audit, mock, readiness, profile_config_checks, policy, &[]).await
}

async fn build_with_recovery(
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
    mock: Arc<CountingBackend>,
    readiness: Arc<dyn ReadinessProbe>,
    profile_config_checks: Vec<pw_backend::Condition>,
    policy: PathwaysConfig,
    recovery_fixtures: &[(&str, RecoveryFixture)],
) -> TestResult<Harness> {
    let ca = test_ca(backend.clone(), audit.clone()).await?;
    let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let roles =
        BackendRoleStore::new(backend.clone(), audit.clone(), vec![pathway_user_role()]).await?;
    let mut registry = BackendRegistry::new();
    registry.register(mock.clone());
    for (name, fixture) in recovery_fixtures {
        registry.register(CountingBackend::named(name, MockControls::default(), *fixture));
    }
    let authority = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
        web_sessions: None,
        ca: ca.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        locks: locks.clone(),
        roles: roles.clone(),
        checker: roles.checker(),
        trust: Arc::new(TrustStore::new(backend.clone())),
        cluster: "test".into(),
        caps: TtlCaps::default(),
    })?);
    let deps = OrchestratorDeps {
        admission: crate::AdmissionPolicy::Development,
        profile_config_checks,
        backends: registry,
        store: PathwayStore::new(backend.clone(), audit.clone()),
        rbac: roles.checker(),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: authority,
        readiness,
        policy: PathwayPolicy::from_config(&policy)?,
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: None,
    };
    Ok(Harness {
        orch: Orchestrator::new(deps),
        backend,
        mock,
        locks,
        audit,
        ca,
    })
}

async fn build_with_config(
    root: pw_config::Root,
) -> TestResult<(Harness, Arc<pw_config::ConfigHandle>)> {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let cfg = Arc::new(pw_config::ConfigHandle::new(root, backend.clone(), audit.clone()).await?);
    let ca = test_ca(backend.clone(), audit.clone()).await?;
    let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let roles =
        BackendRoleStore::new(backend.clone(), audit.clone(), vec![pathway_user_role()]).await?;
    let mut registry = BackendRegistry::new();
    let mock = CountingBackend::new(MockControls::default());
    registry.register(mock.clone());
    let authority = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
        web_sessions: None,
        ca: ca.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        locks: locks.clone(),
        roles: roles.clone(),
        checker: roles.checker(),
        trust: Arc::new(TrustStore::new(backend.clone())),
        cluster: "test".into(),
        caps: TtlCaps::default(),
    })?);
    let deps = OrchestratorDeps {
        admission: crate::AdmissionPolicy::Development,
        profile_config_checks: Vec::new(),
        backends: registry,
        store: PathwayStore::new(backend.clone(), audit.clone()),
        rbac: roles.checker(),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: authority,
        readiness: Arc::new(ImmediateReadiness),
        policy: PathwayPolicy::from_config(&config())?,
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: Some(cfg.clone()),
    };
    Ok((
        Harness {
            orch: Orchestrator::new(deps),
            backend,
            mock,
            locks,
            audit,
            ca,
        },
        cfg,
    ))
}

fn spec(backend: &str) -> PathwaySpec {
    PathwaySpec {
        backend: backend.into(),
        image: ImageSource::KernelRootfs {
            kernel: "k".into(),
            rootfs: "r".into(),
        },
        vcpus: 2,
        mem_mib: 1024,
        disk_mib: 2048,
        network: NetworkMode::InMemory,
        egress: EgressPolicy::unrestricted(),
        labels: BTreeMap::new(),
        ttl_secs: 600,
        identity: None,
    }
}

fn req(backend: &str) -> CreateReq {
    CreateReq {
        spec: spec(backend),
        roles: vec![],
    }
}

#[tokio::test]
async fn stale_qualification_configuration_denies_before_credentials_or_vm_allocation() -> TestResult
{
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let h = build_with_fence(
        backend,
        audit,
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        vec![pw_backend::Condition::Present {
            key: "/qualification/current".into(),
        }],
        config(),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(h.ca.as_ref(), &alice).await?;
    let issued_before = h
        .audit
        .search(Some(pw_audit::events::CERT_ISSUED.into()), 100)
        .await?
        .len();
    assert!(h
        .orch
        .create(&context, "revoked-create", req("mock"), Vec::new())
        .await
        .is_err());
    assert!(h.orch.list(&alice).await?.is_empty());
    assert!(h
        .mock
        .last_handle
        .lock()
        .map_err(|_| "fixture mutex poisoned")?
        .is_none());
    assert_eq!(
        h.audit
            .search(Some(pw_audit::events::CERT_ISSUED.into()), 100)
            .await?
            .len(),
        issued_before
    );
    Ok(())
}

#[tokio::test]
async fn create_reaches_ready_then_get_list_delete() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;

    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    assert_eq!(pw.status, ComputeStatus::Ready);
    assert_eq!(pw.owner, "alice");
    assert!(pw.handle.is_some());
    assert_eq!(
        pw.connect
            .as_ref()
            .ok_or("missing connection metadata")?
            .tunnel_key,
        format!("pathway/{}", pw.id)
    );

    // get + list are owner-scoped.
    assert_eq!(h.orch.get(&alice, &pw.id).await?.id, pw.id);
    assert_eq!(h.orch.list(&alice).await?.len(), 1);

    // delete tears down and removes the record.
    h.orch
        .delete(&alice, &pw.id, &uuid::Uuid::new_v4().to_string())
        .await?;
    assert!(h.orch.get(&alice, &pw.id).await.is_err());
    assert_eq!(h.orch.list(&alice).await?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn list_all_spans_every_owner() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let bob = owner("bob", &["pathway-user"]);
    let bob_ctx = owner_context(h.ca.as_ref(), &bob).await?;

    let a = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let b = h
        .orch
        .create(
            &bob_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;

    // Owner-scoped list sees only one's own; list_all sees both.
    assert_eq!(h.orch.list(&alice).await?.len(), 1);
    let all = h.orch.list_all().await?;
    assert_eq!(all.len(), 2);
    let owners: std::collections::BTreeSet<_> = all.iter().map(|p| p.owner.as_str()).collect();
    assert!(owners.contains("alice") && owners.contains("bob"));
    let ids: std::collections::BTreeSet<_> = all.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(a.id.as_str()) && ids.contains(b.id.as_str()));
    Ok(())
}

#[tokio::test]
async fn admin_terminate_tears_down_and_audits() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    assert_eq!(pw.status, ComputeStatus::Ready);

    h.orch
        .admin_terminate(&pw.id, &uuid::Uuid::new_v4().to_string(), Vec::new())
        .await?;

    // Record is gone for everyone (owner and admin views).
    assert!(h.orch.list_all().await?.is_empty());
    assert_eq!(h.orch.list(&alice).await?.len(), 0);

    // A pathway.terminated audit event was emitted for this id.
    let events = h
        .audit
        .search(Some("pathway.terminated".into()), 16)
        .await?;
    assert!(
        events
            .iter()
            .any(|e| e.fields.get("pathway").map(String::as_str) == Some(pw.id.as_str())),
        "expected a pathway.terminated event for {}",
        pw.id
    );
    Ok(())
}

#[tokio::test]
async fn force_hide_removes_visibility_but_retains_quota_accounting() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let first = h.orch.create(&alice_ctx, "force-hide-first", req("mock"), Vec::new()).await?;
    h.orch.admin_force_hide(&first.id, "force-hide-delete", Vec::new()).await?;
    assert!(h.orch.list_visible().await?.is_empty());
    assert!(h.orch.list_all().await?.iter().any(|pathway|
        pathway.id == first.id && pathway.status == ComputeStatus::Terminating));
    assert!(h.orch.create(&alice_ctx, "force-hide-second", req("mock"), Vec::new()).await.is_ok());
    assert!(h.orch.create(&alice_ctx, "force-hide-third", req("mock"), Vec::new()).await.is_err());
    Ok(())
}

#[tokio::test]
async fn admin_terminate_unknown_id_is_not_found() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    assert!(matches!(
        h.orch
            .admin_terminate("ghost", "delete-ghost", Vec::new())
            .await,
        Err(pw_errs::Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn live_config_change_tightens_cluster_quota_without_restart() -> TestResult {
    const ROOT: &str = r#"
version: v1
cluster_name: test
pathways:
  enabled: true
  default_backend: mock
  max_total: 10
  role_limits:
    pathway-user:
      backends: [mock]
      max_vcpus: 4
      max_mem_mib: 4096
      max_disk_mib: 0
      max_per_owner: 5
      egress_modes: [unrestricted, restricted]
"#;
    let root = pw_config::Root::from_yaml_str(ROOT)?;
    let (h, cfg) = build_with_config(root).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;

    // First create succeeds (cap is 10, one live).
    let first = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    assert_eq!(first.status, ComputeStatus::Ready);

    // Tighten the cluster cap to 1 at runtime — applied live.
    let outcome = cfg
        .apply(
            pw_config::ConfigPatch {
                path: "pathways.max_total".into(),
                value: serde_json::json!(1),
            },
            "alice",
            "config-max-total",
            Vec::new(),
        )
        .await?;
    assert_eq!(outcome, pw_config::ApplyOutcome::AppliedLive);

    // The next create is now rejected by the freshly-lowered cluster quota (1 live >= 1).
    let err = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(
        matches!(err, pw_errs::Error::Unavailable(_)),
        "expected cluster-quota Unavailable, got {err:?}"
    );
    Ok(())
}

/// Build a harness whose orchestrator authorizes against a live `BackendRoleStore` checker, with a
/// policy that permits the `editor` role. Returns the store so a test can edit roles at runtime.
async fn build_with_store() -> TestResult<(Harness, Arc<BackendRoleStore>)> {
    build_with_store_readiness(Arc::new(ImmediateReadiness)).await
}

async fn build_with_store_readiness(
    readiness: Arc<dyn ReadinessProbe>,
) -> TestResult<(Harness, Arc<BackendRoleStore>)> {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let ca = test_ca(backend.clone(), audit.clone()).await?;
    let locks = Arc::new(BackendLockStore::new(backend.clone()).await?);
    let store: Arc<BackendRoleStore> =
        BackendRoleStore::new(backend.clone(), audit.clone(), vec![]).await?;
    let mut registry = BackendRegistry::new();
    let mock = CountingBackend::new(MockControls::default());
    registry.register(mock.clone());
    let mut role_limits = BTreeMap::new();
    role_limits.insert(
        "editor".to_string(),
        PathwayLimitsConfig {
            backends: vec!["mock".into()],
            max_vcpus: 4,
            max_mem_mib: 4096,
            max_disk_mib: 0,
            max_per_owner: 5,
            egress_modes: vec!["unrestricted".into(), "restricted".into()],
            delegatable_roles: vec![],
        },
    );
    let cfg = PathwaysConfig {
        enabled: true,
        default_backend: Some("mock".into()),
        max_total: Some(10),
        role_limits,
        ..Default::default()
    };
    let roles = store.clone();
    let authority = Arc::new(CredentialAuthority::new(CredentialAuthorityDeps {
        web_sessions: None,
        ca: ca.clone(),
        backend: backend.clone(),
        audit: audit.clone(),
        locks: locks.clone(),
        roles: roles.clone(),
        checker: roles.checker(),
        trust: Arc::new(TrustStore::new(backend.clone())),
        cluster: "test".into(),
        caps: TtlCaps::default(),
    })?);
    let deps = OrchestratorDeps {
        admission: crate::AdmissionPolicy::Development,
        profile_config_checks: Vec::new(),
        backends: registry,
        store: PathwayStore::new(backend.clone(), audit.clone()),
        rbac: roles.checker(),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: authority,
        readiness,
        policy: PathwayPolicy::from_config(&cfg)?,
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_secs(5),
        default_backend: Some("mock".into()),
        config: None,
    };
    Ok((
        Harness {
            orch: Orchestrator::new(deps),
            backend,
            mock,
            locks,
            audit,
            ca,
        },
        store,
    ))
}

fn editor_role() -> Role {
    Role {
        name: "editor".into(),
        allow: vec![Rule {
            resources: vec![ResourceKind::Pathway],
            actions: vec![Action::Create, Action::Read, Action::Delete, Action::List],
            labels: LabelSelector({
                let mut m = BTreeMap::new();
                m.insert("owner".into(), "{{internal.username}}".into());
                m
            }),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    }
}

/// A role created through the (shared) store takes effect on orchestrator authorization decisions
/// with no restart — the point of the dynamic checker (Requirement 8.4).
#[tokio::test]
async fn store_role_edit_changes_orchestrator_authorization_live() -> TestResult {
    let (h, store) = build_with_store().await?;
    let alice = owner("alice", &["editor"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;

    // Before the role exists in the store, creation is denied by default.
    assert!(matches!(
        h.orch
            .create(&alice_ctx, "denied-create", req("mock"), Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));

    // Grant the role through the store (as the admin console would)...
    store
        .put_audited(
            editor_role(),
            h.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("role.upserted")
                    .with("role", "editor")
                    .with("actor", "test")
                    .for_operation("store-role-edit-put", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;

    // ...and the very next create is authorized — no restart, same orchestrator instance.
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    assert_eq!(pw.status, ComputeStatus::Ready);

    // Deleting the role again revokes the access live.
    store
        .delete_audited(
            "editor",
            h.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("role.deleted")
                    .with("role", "editor")
                    .with("actor", "test")
                    .for_operation("store-role-edit-delete", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;
    assert!(matches!(
        h.orch
            .create(&alice_ctx, "denied-create", req("mock"), Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    Ok(())
}

#[tokio::test]
async fn create_denied_without_role() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let nobody = owner("mallory", &["viewer"]); // no pathway-user role
    let nobody_ctx = owner_context(h.ca.as_ref(), &nobody).await?;
    let err = h
        .orch
        .create(
            &nobody_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
    Ok(())
}

#[tokio::test]
async fn create_rejected_for_unpermitted_backend() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    // policy permits only "mock"; "firecracker" is rejected by policy before any side effect.
    let err = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("firecracker"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::BadParameter(_)));
    Ok(())
}

#[tokio::test]
async fn create_rejected_when_spec_exceeds_capability() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let mut r = req("mock");
    r.spec.network = NetworkMode::Vsock; // mock does not support Vsock
    let err = h
        .orch
        .create(&alice_ctx, &uuid::Uuid::new_v4().to_string(), r, Vec::new())
        .await
        .err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::BadParameter(_)));
    Ok(())
}

#[tokio::test]
async fn provision_failure_marks_failed_and_returns_error() -> TestResult {
    let h = build(
        MockControls {
            fail_provision: true,
            ..Default::default()
        },
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let err = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(err.to_string().contains("provision") || matches!(err, pw_errs::Error::Unavailable(_)));
    // The record persists in Failed (not a success, not deleted).
    let all = PathwayStore::new(h.backend.clone(), h.audit.clone())
        .list()
        .await?;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, ComputeStatus::Failed);
    Ok(())
}

#[tokio::test]
async fn readiness_timeout_marks_failed() -> TestResult {
    let h = build(MockControls::default(), Arc::new(NeverReady)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let err = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::Unavailable(_)));
    let all = PathwayStore::new(h.backend.clone(), h.audit.clone())
        .list()
        .await?;
    assert_eq!(all[0].status, ComputeStatus::Failed);
    Ok(())
}

#[tokio::test]
async fn per_owner_quota_enforced() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    // max_per_owner = 2.
    h.orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    h.orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let err = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await
        .err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
    Ok(())
}

#[tokio::test]
async fn locked_owner_cannot_create() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    h.locks
        .create_audited(
            Lock {
                target: "alice".into(),
                reason: "t".into(),
                expires_at: None,
            },
            h.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("lock.created")
                    .with("target", "alice")
                    .with("actor", "test")
                    .for_operation("locked-owner-create-lock", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    assert!(h
        .orch
        .create(&alice_ctx, "locked-create", req("mock"), Vec::new())
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn non_owner_get_is_generic_denial() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let bob = owner("bob", &["pathway-user"]);
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    // Bob cannot see Alice's pathway; the denial does not disclose existence.
    let err = h.orch.get(&bob, &pw.id).await.err_or_fail()?;
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
    // A genuinely missing id yields the same generic denial for a non-admin.
    let err2 = h.orch.get(&bob, "does-not-exist").await.err_or_fail()?;
    assert!(matches!(err2, pw_errs::Error::AccessDenied(_)));
    Ok(())
}

#[tokio::test]
async fn admin_sees_and_deletes_any_pathway() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let admin = owner("root", &["admin"]);
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    // Admin lists all and can delete another owner's pathway (Requirement 11.5).
    assert_eq!(h.orch.list(&admin).await?.len(), 1);
    h.orch
        .delete(&admin, &pw.id, &uuid::Uuid::new_v4().to_string())
        .await?;
    assert_eq!(h.orch.list(&alice).await?.len(), 0);
    Ok(())
}

// --- background maintenance loops (Task 9) -----------------------------------------------------

/// Force a Pathway record's `expires_at` into the past, including its admission authority marker.
async fn expire_record(store: &PathwayStore, backend: &dyn Backend, id: &str) -> TestResult {
    let mut p = store.get(id).await?;
    p.expires_at = SystemTime::now() - Duration::from_secs(1);
    let mut operation = store
        .operation(&p.operation_id)
        .await?
        .ok_or("missing operation")?;
    let phase = operation.phase;
    store
        .advance(&mut operation, phase, Some(&p), Vec::new())
        .await?;
    let key = format!("{RUNTIME_AUTHORITY_PREFIX}{id}");
    let item = backend.get(&key).await?;
    let mut marker: RuntimeAuthorityRecord = serde_json::from_slice(&item.value)?;
    marker.expires_at = p.expires_at;
    backend.put(Item::new(item.key, serde_json::to_vec(&marker)?)).await?;
    Ok(())
}

#[tokio::test]
async fn recovery_isolates_invalid_backend_inventory() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let h = build_with_recovery(
        backend.clone(),
        audit,
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        config(),
        &[("invalid", RecoveryFixture::Invalid), ("healthy", RecoveryFixture::Quarantined)],
    )
    .await?;

    h.orch.recover_once().await?;
    let quarantines = backend
        .get_range(RECOVERY_QUARANTINE_PREFIX, "/pathway_recovery_quarantine0", 0)
        .await?;
    assert_eq!(quarantines.len(), 2, "both independent backend observations persist quarantine");
    let records = quarantines
        .iter()
        .map(|item| serde_json::from_slice::<crate::record::RecoveryQuarantine>(&item.value))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(records.iter().any(|record| record.backend == "invalid"));
    assert!(records.iter().any(|record| record.backend == "healthy"));
    Ok(())
}

#[tokio::test]
async fn blocked_inventory_backend_does_not_stop_healthy_backend() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let h = build_with_recovery(
        backend.clone(),
        audit,
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        config(),
        &[("blocked", RecoveryFixture::Blocked), ("healthy", RecoveryFixture::Quarantined)],
    )
    .await?;
    let observation = async {
        loop {
            let quarantines = backend
                .get_range(RECOVERY_QUARANTINE_PREFIX, "/pathway_recovery_quarantine0", 0)
                .await?;
            if let Some(item) = quarantines.first() {
                let record: crate::record::RecoveryQuarantine = serde_json::from_slice(&item.value)?;
                assert_eq!(record.backend, "healthy");
                return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(());
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        result = h.orch.recover_once() => {
            result?;
            return Err("blocked backend unexpectedly completed".into());
        }
        result = tokio::time::timeout(Duration::from_secs(1), observation) => result??,
    }
    Ok(())
}

#[tokio::test]
async fn reaper_reclaims_expired_pathway() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let store = PathwayStore::new(h.backend.clone(), h.audit.clone());

    // Not yet expired: reaper leaves it.
    h.orch.reap_once().await?;
    assert!(store.get(&pw.id).await.is_ok());

    // Expiry is admission-only; physical cleanup is an explicit second pass.
    expire_record(&store, h.backend.as_ref(), &pw.id).await?;
    h.orch.reap_once().await?;
    assert!(store.get(&pw.id).await.is_ok());
    assert!(h.backend.get(&format!("{RUNTIME_AUTHORITY_PREFIX}{}", pw.id)).await.is_err());
    h.orch.cleanup_once().await?;
    assert!(store.get(&pw.id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn reaper_reclaims_failed_runtime_after_destroy_acknowledgement() -> TestResult {
    let h = build(MockControls::default(), Arc::new(NeverReady)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let _ = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await;

    let store = PathwayStore::new(h.backend.clone(), h.audit.clone());
    assert_eq!(store.list().await?.len(), 1);
    h.orch.reap_once().await?;
    assert_eq!(store.list().await?.len(), 1);
    h.orch.cleanup_once().await?;
    assert_eq!(store.list().await?.len(), 0);
    Ok(())
}

#[tokio::test]
async fn lock_enforcement_tears_down_owner_pathways() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let store = PathwayStore::new(h.backend.clone(), h.audit.clone());

    // No lock yet: enforcement leaves it.
    h.orch.enforce_locks_once().await?;
    assert!(store.get(&pw.id).await.is_ok());

    // Lock the owner: enforcement tears the Pathway down (Req 12.3).
    h.locks
        .create_audited(
            Lock {
                target: "alice".into(),
                reason: "compromise".into(),
                expires_at: None,
            },
            h.audit.clone(),
            AuditIntent::new(
                AuditEvent::new("lock.created")
                    .with("target", "alice")
                    .with("actor", "test")
                    .for_operation("lock-enforcement-create-lock", "commit"),
                Vec::new(),
                None,
            ),
        )
        .await?;
    h.orch.enforce_locks_once().await?;
    assert!(store.get(&pw.id).await.is_ok(), "lock enforcement retains the source record");
    assert!(h.backend.get(&format!("{RUNTIME_AUTHORITY_PREFIX}{}", pw.id)).await.is_err());
    h.orch.cleanup_once().await?;
    assert!(store.get(&pw.id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn reconcile_uses_durable_ownership_when_metadata_handle_is_stale() -> TestResult {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let store = PathwayStore::new(h.backend.clone(), h.audit.clone());

    // The durable allocation journal must recover ownership even if metadata loses its handle.
    let mut rec = store.get(&pw.id).await?;
    rec.handle = Some(pw_pathways::VmHandle::new("mock-orphan-999"));
    let mut operation = store
        .operation(&rec.operation_id)
        .await?
        .ok_or("missing operation")?;
    let phase = operation.phase;
    store
        .advance(&mut operation, phase, Some(&rec), Vec::new())
        .await?;

    h.orch.reconcile_once().await?;
    assert!(store.get(&pw.id).await.is_ok(), "observation retains source record before cleanup");
    h.orch.cleanup_once().await?;
    assert!(store.get(&pw.id).await.is_err(), "cleanup removes the source record");
    assert_eq!(
        h.mock
            .status(pw.handle.as_ref().ok_or("missing handle")?)
            .await?,
        ComputeStatus::Terminated
    );
    Ok(())
}
#[tokio::test]
async fn rewritten_pathway_cannot_release_runtime() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let h = build_with_audit(
        backend.clone(),
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;

    // Copy valid evidence to a fresh row revision without audit acceptance. The spawned
    // consumer must reject the rewritten metadata before invoking the runtime.
    let row = backend.get(&pw.key()).await?;
    backend.put(row).await?;
    let orch = h.orch;
    let consumer = {
        let caller = alice.clone();
        let id = pw.id.clone();
        tokio::spawn(async move { orch.status(&caller, &id).await })
    };
    let result = consumer.await?;
    assert!(matches!(result, Err(pw_errs::Error::AccessDenied(_))));
    assert_eq!(h.mock.status_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn audit_outage_still_destroys_runtime_and_retains_cleanup_ownership() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let h = build_with_audit(
        backend.clone(),
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    let handle = pw
        .handle
        .clone()
        .ok_or("created pathway missing runtime handle")?;
    audit.fail();

    // Audit release and record deletion fail, but safety teardown still destroys the owned runtime.
    let error = h
        .orch
        .admin_terminate(&pw.id, &uuid::Uuid::new_v4().to_string(), Vec::new())
        .await
        .err()
        .ok_or("teardown unexpectedly accepted during audit outage")?;
    assert!(matches!(error, pw_errs::Error::Unavailable(_)));
    assert_eq!(h.mock.destroy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.mock.status(&handle).await?, ComputeStatus::Terminated);
    let store = PathwayStore::new(backend, h.audit.clone());
    assert!(
        store.get(&pw.id).await.is_ok(),
        "failed audit deletion must retain ownership"
    );
    Ok(())
}

#[tokio::test]
async fn audit_outage_blocks_reconcile_status_hook() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let h = build_with_audit(
        backend.clone(),
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;
    audit.fail();

    let orch = h.orch;
    let result = tokio::spawn(async move { orch.reconcile_once().await }).await?;
    assert!(result.is_ok(), "per-item isolation keeps the pass successful");
    assert_eq!(h.mock.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(h.mock.destroy_calls.load(Ordering::SeqCst), 0);
    assert!(PathwayStore::new(backend, h.audit)
        .get(&pw.id)
        .await
        .is_ok());
    Ok(())
}
#[tokio::test]
async fn reconcile_isolates_concurrent_lifecycle_conflict() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let h = build_with_audit(
        backend.clone(),
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    let pw = h
        .orch
        .create(
            &alice_ctx,
            &uuid::Uuid::new_v4().to_string(),
            req("mock"),
            Vec::new(),
        )
        .await?;

    audit.conflict_next_status_release();
    h.orch.reconcile_once().await?;

    assert!(PathwayStore::new(backend, h.audit).get(&pw.id).await.is_ok());
    assert_eq!(h.mock.destroy_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn create_audit_failure_after_provision_cleans_up_runtime() -> TestResult {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let h = build_with_audit(
        backend,
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    h.mock.fail_after_provision(audit)?;
    let alice = owner("alice", &["pathway-user"]);
    let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
    assert!(h
        .orch
        .create(&alice_ctx, "audit-loss-create", req("mock"), Vec::new())
        .await
        .is_err());
    assert_eq!(h.mock.destroy_calls.load(Ordering::SeqCst), 1);
    let handle = h
        .mock
        .last_handle
        .lock()
        .map_err(|_| "fixture mutex poisoned")?
        .clone()
        .ok_or("missing provision handle")?;
    assert_eq!(h.mock.status(&handle).await?, ComputeStatus::Terminated);
    Ok(())
}

#[derive(Default)]
struct AdmissionReadinessGate {
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait]
impl ReadinessProbe for AdmissionReadinessGate {
    async fn await_ready(&self, _tunnel_key: &str, deadline: Instant) -> pw_errs::Result<()> {
        self.entered.notify_one();
        tokio::time::timeout_at(deadline.into(), self.resume.notified())
            .await
            .map_err(|_| pw_errs::Error::unavailable("readiness gate deadline exceeded"))?;
        Ok(())
    }
}

#[tokio::test]
async fn second_replica_revocation_fences_ready_publication() -> TestResult {
    #[derive(Debug)]
    enum Revocation {
        RoleEdit,
        RoleDelete,
        Lock,
    }
    for change in [
        Revocation::RoleEdit,
        Revocation::RoleDelete,
        Revocation::Lock,
    ] {
        let gate = Arc::new(AdmissionReadinessGate::default());
        let (h, _) = build_with_store_readiness(gate.clone()).await?;
        let replica_roles =
            BackendRoleStore::new(h.backend.clone(), h.audit.clone(), Vec::new()).await?;
        let replica_locks = BackendLockStore::new(h.backend.clone()).await?;
        replica_roles
            .put_audited(
                editor_role(),
                h.audit.clone(),
                AuditIntent::new(
                    AuditEvent::new("role.upserted").for_operation("race-seed", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await?;
        let alice = owner("alice", &["editor"]);
        let alice_ctx = owner_context(h.ca.as_ref(), &alice).await?;
        let mutate = async {
            gate.entered.notified().await;
            let intent = AuditIntent::new(
                AuditEvent::new("test.authority_revoked").for_operation("race-revoke", "commit"),
                Vec::new(),
                None,
            );
            match change {
                Revocation::RoleEdit => {
                    let mut role = editor_role();
                    role.allow.clear();
                    replica_roles
                        .put_audited(role, h.audit.clone(), intent)
                        .await?;
                }
                Revocation::RoleDelete => {
                    replica_roles
                        .delete_audited("editor", h.audit.clone(), intent)
                        .await?;
                }
                Revocation::Lock => {
                    replica_locks
                        .create_audited(
                            Lock {
                                target: "alice".into(),
                                reason: "revoked on replica B".into(),
                                expires_at: None,
                            },
                            h.audit.clone(),
                            intent,
                        )
                        .await?;
                }
            }
            gate.resume.notify_one();
            Ok::<(), pw_errs::Error>(())
        };
        let (created, mutated) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(
                h.orch
                    .create(&alice_ctx, "authority-race-create", req("mock"), Vec::new()),
                mutate
            )
        })
        .await?;
        mutated?;
        assert!(created.is_err(), "{change:?} admitted a revoked Pathway");
        let handle = h
            .mock
            .last_handle
            .lock()
            .map_err(|_| "fixture mutex poisoned")?
            .clone()
            .ok_or("missing provision handle")?;
        assert_eq!(
            h.mock.status(&handle).await?,
            ComputeStatus::Terminated,
            "{change:?}"
        );
        assert!(
            h.orch
                .list_all()
                .await?
                .iter()
                .all(|pathway| pathway.status != ComputeStatus::Ready),
            "{change:?} published Ready"
        );
    }
    Ok(())
}

#[tokio::test]
async fn operation_replay_survives_replica_restart_and_preserves_ownership() -> TestResult {
    let first = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(first.ca.as_ref(), &alice).await?;
    let created = first
        .orch
        .create(&context, "durable-create", req("mock"), Vec::new())
        .await?;
    let second = build_with_audit(
        first.backend.clone(),
        first.audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let replayed = second
        .orch
        .create(&context, "durable-create", req("mock"), Vec::new())
        .await?;
    assert_eq!(
        (replayed.id, replayed.generation),
        (created.id.clone(), created.generation.clone())
    );
    assert_eq!(second.mock.provision_calls.load(Ordering::SeqCst), 0);

    let mut different = req("mock");
    different.spec.vcpus = 3;
    assert!(matches!(
        second
            .orch
            .create(&context, "durable-create", different, Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    let bob = owner("bob", &["pathway-user"]);
    let bob_context = owner_context(second.ca.as_ref(), &bob).await?;
    assert!(matches!(
        second
            .orch
            .create(&bob_context, "durable-create", req("mock"), Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    first
        .orch
        .delete(&alice, &created.id, "durable-delete")
        .await?;
    second
        .orch
        .delete(&alice, &created.id, "durable-delete")
        .await?;
    assert_eq!(first.mock.destroy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second.mock.destroy_calls.load(Ordering::SeqCst), 0);
    assert!(second
        .orch
        .create(&context, "durable-create", req("mock"), Vec::new())
        .await
        .is_err());
    assert_eq!(second.mock.provision_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn replicas_cannot_overcommit_owner_cluster_or_host_capacity() -> TestResult {
    for constraint in ["owner", "cluster", "host"] {
        let backend = MemoryBackend::new();
        let audit = ToggleAudit::new(backend.clone());
        let mut policy = config();
        if constraint == "owner" {
            policy
                .role_limits
                .get_mut("pathway-user")
                .ok_or("missing policy")?
                .max_per_owner = 1;
        } else if constraint == "cluster" {
            policy.max_total = Some(1);
        }
        let a = build_with_fence(
            backend.clone(),
            audit.clone(),
            CountingBackend::new(MockControls::default()),
            Arc::new(ImmediateReadiness),
            Vec::new(),
            policy.clone(),
        )
        .await?;
        let b = build_with_fence(
            backend,
            audit.clone(),
            CountingBackend::new(MockControls::default()),
            Arc::new(ImmediateReadiness),
            Vec::new(),
            policy,
        )
        .await?;
        if constraint == "host" {
            a.mock.host_capacity.store(1, Ordering::SeqCst);
            b.mock.host_capacity.store(1, Ordering::SeqCst);
        }
        let alice = owner("alice", &["pathway-user"]);
        let other = owner(
            if constraint == "owner" {
                "alice"
            } else {
                "bob"
            },
            &["pathway-user"],
        );
        let context_a = owner_context(a.ca.as_ref(), &alice).await?;
        let context_b = owner_context(b.ca.as_ref(), &other).await?;
        *audit
            .admission_barrier
            .lock()
            .map_err(|_| "barrier mutex poisoned")? = Some(Arc::new(tokio::sync::Barrier::new(2)));
        let (left, right) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                a.orch
                    .create(&context_a, "replica-a", req("mock"), Vec::new()),
                b.orch
                    .create(&context_b, "replica-b", req("mock"), Vec::new())
            )
        })
        .await?;
        assert_ne!(
            left.is_ok(),
            right.is_ok(),
            "{constraint}: {left:?}, {right:?}"
        );
        let rejected_operation = if left.is_ok() {
            "replica-b"
        } else {
            "replica-a"
        };
        let accepted_operation = if left.is_ok() {
            "replica-a"
        } else {
            "replica-b"
        };
        let accepted_events = audit.search(None, 1000).await?;
        assert!(accepted_events
            .iter()
            .any(|event| event.operation_id == accepted_operation));
        assert!(
            !accepted_events
                .iter()
                .any(|event| event.operation_id == rejected_operation),
            "{constraint}: rejected reservation emitted accepted audit evidence"
        );
        assert_eq!(
            a.mock.provision_calls.load(Ordering::SeqCst)
                + b.mock.provision_calls.load(Ordering::SeqCst),
            1,
            "{constraint}"
        );
        let pathways = a.orch.list_all().await?;
        assert_eq!(pathways.len(), 1, "{constraint}");
        assert_eq!(pathways[0].status, ComputeStatus::Ready, "{constraint}");
    }
    Ok(())
}

#[tokio::test]
async fn lost_provision_response_retains_capacity_across_restart() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let mut policy = config();
    policy
        .role_limits
        .get_mut("pathway-user")
        .ok_or("missing policy")?
        .max_per_owner = 1;
    let first = build_with_fence(
        backend.clone(),
        audit.clone(),
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy.clone(),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(first.ca.as_ref(), &alice).await?;
    first
        .mock
        .lose_provision_response
        .store(true, Ordering::SeqCst);
    assert!(first
        .orch
        .create(&context, "lost-provision", req("mock"), Vec::new())
        .await
        .is_err());
    let handle = first
        .mock
        .last_handle
        .lock()
        .map_err(|_| "handle mutex poisoned")?
        .clone()
        .ok_or("allocation was not exercised")?;
    assert!(first.mock.status(&handle).await?.is_live());
    let second = build_with_fence(
        backend,
        audit,
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy,
    )
    .await?;
    let replay = second
        .orch
        .create(&context, "lost-provision", req("mock"), Vec::new())
        .await?;
    assert_eq!(replay.status, ComputeStatus::Failed);
    second.orch.maintain_once().await?;
    assert!(matches!(
        second
            .orch
            .create(&context, "replacement", req("mock"), Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    assert_eq!(first.mock.provision_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second.mock.provision_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn lost_admission_reply_resumes_the_persisted_generation() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let first = build_with_audit(
        backend.clone(),
        audit.clone(),
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(first.ca.as_ref(), &alice).await?;
    audit.lose_admission_reply.store(true, Ordering::SeqCst);
    let pending = first
        .orch
        .create(&context, "lost-admission", req("mock"), Vec::new())
        .await?;
    assert_eq!(pending.status, ComputeStatus::Pending);
    assert_eq!(first.mock.provision_calls.load(Ordering::SeqCst), 0);
    let second = build_with_audit(
        backend,
        audit,
        MockControls::default(),
        Arc::new(ImmediateReadiness),
    )
    .await?;
    let ready = second
        .orch
        .create(&context, "lost-admission", req("mock"), Vec::new())
        .await?;
    assert_eq!(
        (ready.id, ready.generation),
        (pending.id, pending.generation)
    );
    assert_eq!(ready.status, ComputeStatus::Ready);
    assert_eq!(second.mock.provision_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn lost_delete_reply_replays_without_releasing_capacity_twice() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = ToggleAudit::new(backend.clone());
    let mut policy = config();
    policy
        .role_limits
        .get_mut("pathway-user")
        .ok_or("missing policy")?
        .max_per_owner = 1;
    let first = build_with_fence(
        backend.clone(),
        audit.clone(),
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy.clone(),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(first.ca.as_ref(), &alice).await?;
    let pathway = first
        .orch
        .create(&context, "first-create", req("mock"), Vec::new())
        .await?;
    audit.lose_delete_reply.store(true, Ordering::SeqCst);
    assert!(first
        .orch
        .delete(&alice, &pathway.id, "lost-delete")
        .await
        .is_err());
    let second = build_with_fence(
        backend,
        audit,
        CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy,
    )
    .await?;
    second
        .orch
        .delete(&alice, &pathway.id, "lost-delete")
        .await?;
    let replacement = second
        .orch
        .create(&context, "next-create", req("mock"), Vec::new())
        .await?;
    assert_eq!(replacement.status, ComputeStatus::Ready);
    second
        .orch
        .delete(&alice, &pathway.id, "lost-delete")
        .await?;
    assert!(matches!(
        second
            .orch
            .create(&context, "over-quota", req("mock"), Vec::new())
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    assert_eq!(first.mock.destroy_calls.load(Ordering::SeqCst), 1);
    assert_eq!(second.mock.destroy_calls.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn cancellation_preserves_inflight_runtime_ownership_across_restart() -> TestResult {
    for boundary in ["start", "readiness", "destroy"] {
        let backend = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let runtime = CountingBackend::new(MockControls::default());
        let mut policy = config();
        policy
            .role_limits
            .get_mut("pathway-user")
            .ok_or("missing policy")?
            .max_per_owner = 1;
        let first = build_with_fence(
            backend.clone(),
            audit.clone(),
            runtime.clone(),
            Arc::new(ImmediateReadiness),
            Vec::new(),
            policy.clone(),
        )
        .await?;
        let alice = owner("alice", &["pathway-user"]);
        let context = owner_context(first.ca.as_ref(), &alice).await?;
        let orchestrator = Arc::new(first.orch);
        let ready = if boundary == "destroy" {
            Some(
                orchestrator
                    .create(&context, "cancel-create", req("mock"), Vec::new())
                    .await?,
            )
        } else {
            None
        };
        runtime
            .hold_start
            .store(boundary == "start", Ordering::SeqCst);
        runtime
            .hold_readiness
            .store(boundary == "readiness", Ordering::SeqCst);
        runtime
            .hold_destroy
            .store(boundary == "destroy", Ordering::SeqCst);
        let worker = orchestrator.clone();
        let actor = alice.clone();
        let source = context.clone();
        let pending = tokio::spawn(async move {
            if let Some(pathway) = ready {
                worker.delete(&actor, &pathway.id, "cancel-delete").await
            } else {
                worker
                    .create(&source, "cancel-create", req("mock"), Vec::new())
                    .await
                    .map(|_| ())
            }
        });
        tokio::time::timeout(Duration::from_secs(5), runtime.effect_entered.notified()).await?;
        pending.abort();
        assert!(
            pending.await.is_err_and(|error| error.is_cancelled()),
            "{boundary}"
        );
        let second = build_with_fence(
            backend,
            audit,
            runtime.clone(),
            Arc::new(ImmediateReadiness),
            Vec::new(),
            policy,
        )
        .await?;
        let pathway = second
            .orch
            .list_all()
            .await?
            .into_iter()
            .next()
            .ok_or("ownership lost")?;
        let handle = pathway.handle.as_ref().ok_or("runtime handle lost")?;
        if boundary != "destroy" {
            let replay = second
                .orch
                .create(&context, "cancel-create", req("mock"), Vec::new())
                .await?;
            assert_eq!(replay.status, ComputeStatus::Provisioning, "{boundary}");
        }
        assert_eq!(runtime.start_calls.load(Ordering::SeqCst), 1, "{boundary}");
        assert!(
            matches!(
                second
                    .orch
                    .create(&context, "premature-replacement", req("mock"), Vec::new())
                    .await,
                Err(pw_errs::Error::AccessDenied(_))
            ),
            "{boundary}"
        );
        runtime.hold_start.store(false, Ordering::SeqCst);
        runtime.hold_readiness.store(false, Ordering::SeqCst);
        runtime.hold_destroy.store(false, Ordering::SeqCst);
        second
            .orch
            .delete(
                &alice,
                &pathway.id,
                if boundary == "destroy" {
                    "cancel-delete"
                } else {
                    "after-cancel"
                },
            )
            .await?;
        assert_eq!(
            runtime.status(handle).await?,
            ComputeStatus::Terminated,
            "{boundary}"
        );
        let replacement = second
            .orch
            .create(&context, "replacement", req("mock"), Vec::new())
            .await?;
        assert_eq!(replacement.status, ComputeStatus::Ready, "{boundary}");
        assert_eq!(
            runtime.provision_calls.load(Ordering::SeqCst),
            2,
            "{boundary}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn uncertain_allocation_survives_sqlite_close_and_reopen() -> TestResult {
    let directory = tempfile::tempdir()?;
    let database = directory.path().join("admission.sqlite");
    let path = database.to_str().ok_or("invalid fixture database path")?;
    let backend = pw_backend_sqlite::SqliteBackend::open(path).await?;
    let runtime = CountingBackend::new(MockControls::default());
    let mut policy = config();
    policy
        .role_limits
        .get_mut("pathway-user")
        .ok_or("missing policy")?
        .max_per_owner = 1;
    let first = build_with_fence(
        backend.clone(),
        Arc::new(BackendLog::new(backend.clone())),
        runtime.clone(),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy.clone(),
    )
    .await?;
    let alice = owner("alice", &["pathway-user"]);
    let context = owner_context(first.ca.as_ref(), &alice).await?;
    runtime
        .lose_provision_response
        .store(true, Ordering::SeqCst);
    assert!(first
        .orch
        .create(&context, "disk-durable", req("mock"), Vec::new())
        .await
        .is_err());
    let saved = first
        .orch
        .list_all()
        .await?
        .into_iter()
        .next()
        .ok_or("ownership not persisted")?;
    backend.close().await?;
    drop(first);
    let reopened = pw_backend_sqlite::SqliteBackend::open(path).await?;
    let second = build_with_fence(
        reopened.clone(),
        Arc::new(BackendLog::new(reopened.clone())),
        runtime.clone(),
        Arc::new(ImmediateReadiness),
        Vec::new(),
        policy,
    )
    .await?;
    let replay = second
        .orch
        .create(&context, "disk-durable", req("mock"), Vec::new())
        .await?;
    assert_eq!((replay.id, replay.generation), (saved.id, saved.generation));
    assert_eq!(replay.status, ComputeStatus::Failed);
    second.orch.maintain_once().await?;
    assert!(matches!(
        second
            .orch
            .create(
                &context,
                "replacement-after-reopen",
                req("mock"),
                Vec::new()
            )
            .await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
    assert_eq!(runtime.provision_calls.load(Ordering::SeqCst), 1);
    reopened.close().await?;
    Ok(())
}

#[tokio::test]
async fn accepted_egress_update_revokes_old_grants_but_missing_ack_remains_pending() -> TestResult {
    use pw_session::guard::{SessionGuard, SessionRuntime};
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let owner = owner_context(h.ca.as_ref(), &alice).await?;
    let pathway = h.orch.create(&owner, "egress-create", req("mock"), Vec::new()).await?;
    let runtime = SessionRuntime::new(h.backend.clone());
    let (source, checks) = h.orch.egress_owner_admission(&pathway, &EgressPolicy::unrestricted()).await?;
    let root = SessionGuard::admit(&runtime, source.clone(), checks.clone(), pathway.expires_at).await?;
    let (initial, predicates) = h.orch.egress_policy_snapshot(&pathway).await?;
    let mut flow_checks = checks;
    flow_checks.add_conditions(predicates.clone());
    let flow = SessionGuard::admit(&runtime, source, flow_checks, pathway.expires_at).await?;
    let denied = EgressPolicy::restricted(Vec::new());
    // No engine ACK is available. Acceptance revokes grants without fabricating success.
    let result = h.orch.update_egress_policy(
        &alice, &pathway.id, "egress-update", &initial.revision, denied.clone(), Vec::new(),
    ).await;
    assert!(matches!(result, Err(pw_errs::Error::Unavailable(_))));
    let (accepted, _) = h.orch.egress_policy_snapshot(&pathway).await?;
    assert_ne!(accepted.revision, initial.revision);
    assert_eq!(accepted.policy, denied);
    tokio::time::timeout(Duration::from_secs(3), flow.cancellation_token().cancelled()).await?;
    assert!(h.orch.store().watermark(&predicates).await.is_err());
    assert!(!root.cancellation_token().is_cancelled(), "policy cutover revoked runtime lifetime");
    flow.stop().await?;
    let retry = h.orch.update_egress_policy(
        &alice, &pathway.id, "egress-update", &initial.revision, denied.clone(), Vec::new(),
    ).await;
    assert!(matches!(retry, Err(pw_errs::Error::Unavailable(_))));
    assert_eq!(h.orch.egress_policy_snapshot(&pathway).await?.0, accepted);
    assert!(h.orch.update_egress_policy(
        &alice, &pathway.id, "overtaking-update", &accepted.revision,
        EgressPolicy::unrestricted(), Vec::new(),
    ).await.is_err(), "a second update overtook unresolved host cutover");
    assert!(h.orch.update_egress_policy(
        &alice, &pathway.id, "egress-update", &initial.revision,
        EgressPolicy::unrestricted(), Vec::new(),
    ).await.is_err(), "operation ID reuse changed accepted intent");
    let mut update = h.orch.store().begin_egress_update(
        &pathway, "alice", &initial.revision, denied, "egress-update", Vec::new(),
    ).await?;
    assert!(update.take_acknowledgement().is_none());
    let pending = h.orch.store().prepare_egress_delivery(update).await?;
    assert!(h.orch.store().acknowledge_egress_update(pending, pw_pathways::EgressStatus {
        generation: 1, revision: initial.revision, ready: true, stopped: false,
    }, Vec::new()).await.is_err(), "an ACK for the previous revision completed cutover");
    assert_eq!(h.orch.egress_policy_snapshot(&pathway).await?.0, accepted);
    root.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn catalog_revision_not_marker_value_controls_live_egress_authority() -> TestResult {
    use pw_session::guard::{SessionGuard, SessionRuntime};
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let marker = pw_adminops::relays::RELAY_CATALOG_GENERATION_KEY;
    h.backend.put(pw_backend::Item::new(marker, b"1".to_vec())).await?;
    let alice = owner("alice", &["pathway-user"]);
    let owner = owner_context(h.ca.as_ref(), &alice).await?;
    let pathway = h.orch.create(&owner, "catalog-create", req("mock"), Vec::new()).await?;
    let runtime = SessionRuntime::new(h.backend.clone());
    let (source, checks) = h.orch.egress_owner_admission(&pathway, &EgressPolicy::unrestricted()).await?;
    let root = SessionGuard::admit(&runtime, source.clone(), checks.clone(), pathway.expires_at).await?;
    let (_, predicates) = h.orch.egress_policy_snapshot(&pathway).await?;
    let mut flow_checks = checks;
    flow_checks.add_conditions(predicates.clone());
    let flow = SessionGuard::admit(&runtime, source, flow_checks, pathway.expires_at).await?;
    // Catalog writers retain the value; only its backend revision changes.
    h.backend.put(pw_backend::Item::new(marker, b"1".to_vec())).await?;
    tokio::time::timeout(Duration::from_secs(3), flow.cancellation_token().cancelled()).await?;
    assert!(h.orch.store().watermark(&predicates).await.is_err());
    assert!(!root.cancellation_token().is_cancelled());
    flow.stop().await?;
    root.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn egress_update_cannot_exceed_the_owners_configured_modes() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let mut policy = config();
    policy.role_limits.get_mut("pathway-user").ok_or("missing fixture limits")?
        .egress_modes = vec!["restricted".into()];
    let h = build_with_fence(
        backend, audit, CountingBackend::new(MockControls::default()),
        Arc::new(ImmediateReadiness), Vec::new(), policy,
    ).await?;
    let alice = owner("alice", &["pathway-user"]);
    let owner = owner_context(h.ca.as_ref(), &alice).await?;
    let mut create = req("mock");
    create.spec.egress = EgressPolicy::restricted(Vec::new());
    let pathway = h.orch.create(&owner, "restricted-create", create, Vec::new()).await?;
    let before = h.orch.egress_policy_snapshot(&pathway).await?.0;
    assert!(matches!(h.orch.update_egress_policy(
        &alice, &pathway.id, "widen-mode", &before.revision,
        EgressPolicy::unrestricted(), Vec::new(),
    ).await, Err(pw_errs::Error::BadParameter(_))));
    assert_eq!(h.orch.egress_policy_snapshot(&pathway).await?.0, before);
    Ok(())
}

#[tokio::test]
async fn oversized_policy_is_rejected_before_revocation_or_operation_acceptance() -> TestResult {
    use pw_session::guard::{SessionGuard, SessionRuntime};
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness)).await?;
    let alice = owner("alice", &["pathway-user"]);
    let owner = owner_context(h.ca.as_ref(), &alice).await?;
    let pathway = h.orch.create(&owner, "bounded-create", req("mock"), Vec::new()).await?;
    let (initial, predicates) = h.orch.egress_policy_snapshot(&pathway).await?;
    let (source, mut checks) = h.orch.egress_owner_admission(&pathway, &initial.policy).await?;
    checks.add_conditions(predicates.clone());
    let runtime = SessionRuntime::new(h.backend.clone());
    let flow = SessionGuard::admit(&runtime, source, checks, pathway.expires_at).await?;
    let suffix = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(57));
    let oversized = EgressPolicy::restricted((0..256).map(|index| format!("{index}.{suffix}")).collect());
    assert!(matches!(h.orch.update_egress_policy(
        &alice, &pathway.id, "bounded-update", &initial.revision, oversized, Vec::new(),
    ).await, Err(pw_errs::Error::BadParameter(_))));
    assert_eq!(h.orch.egress_policy_snapshot(&pathway).await?.0, initial);
    h.backend.watermark(&predicates).await?;
    assert!(!flow.cancellation_token().is_cancelled());
    assert!(matches!(h.orch.update_egress_policy(
        &alice, &pathway.id, "bounded-update", &initial.revision,
        EgressPolicy::restricted(Vec::new()), Vec::new(),
    ).await, Err(pw_errs::Error::Unavailable(_))));
    tokio::time::timeout(Duration::from_secs(3), flow.cancellation_token().cancelled()).await?;
    flow.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

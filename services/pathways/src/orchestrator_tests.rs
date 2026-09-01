//! Orchestrator lifecycle integration tests against the in-process Mock backend (Task 8.5;
//! Requirements 1, 2.4, 6.4, 11.2, 11.4).
//!
//! This entire file is test-only: it is declared `#[cfg(test)]` in `lib.rs` and gated below.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::delegate::CaDelegator;
use crate::orchestrator::{CreateReq, Orchestrator, OrchestratorDeps};
use crate::policy::PathwayPolicy;
use crate::readiness::{ImmediateReadiness, NeverReady, ReadinessProbe};
use crate::record::PathwayStore;
use pw_audit::{BufferLog, Log};
use pw_backend::MemoryBackend;
use pw_ca::{CertAuthority, Encryptor};
use pw_config::{PathwayLimitsConfig, PathwaysConfig};
use pw_identity::{CertIdentity, Identity};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_pathways::{
    BackendRegistry, ComputeStatus, EgressPolicy, ImageSource, MockBackend, MockControls,
    NetworkMode, PathwaySpec,
};
use pw_rbac::{
    Action, BackendRoleStore, LabelSelector, ResourceKind, Role, RoleChecker, RoleStore, Rule,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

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
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        not_after: SystemTime::now() + Duration::from_secs(3600),
    }
}

/// A role granting Pathway create/read/delete scoped to the owner label.
fn pathway_user_role() -> Role {
    Role {
        name: "pathway-user".into(),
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
    backend: Arc<MemoryBackend>,
    locks: Arc<BackendLockStore>,
    audit: Arc<BufferLog>,
}

fn build(controls: MockControls, readiness: Arc<dyn ReadinessProbe>) -> Harness {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let ca = Arc::new(CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap());
    let locks = Arc::new(BackendLockStore::new(backend.clone()));
    let audit = Arc::new(BufferLog::new(256));
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(MockBackend::with_controls("mock", controls)));

    let deps = OrchestratorDeps {
        backends: registry,
        store: PathwayStore::new(backend.clone()),
        rbac: Arc::new(RoleChecker::new(vec![pathway_user_role()])),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: Arc::new(CaDelegator::new(ca, locks.clone(), "test")),
        readiness,
        policy: PathwayPolicy::from_config(&config()).unwrap(),
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: None,
    };
    Harness {
        orch: Orchestrator::new(deps),
        backend,
        locks,
        audit,
    }
}

/// Build a harness whose orchestrator reads its Pathways limits from a live `ConfigHandle`, so a
/// runtime config change is observed without reconstruction (Requirement 11.2).
fn build_with_config(cfg: Arc<pw_config::ConfigHandle>) -> Harness {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let ca = Arc::new(CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap());
    let locks = Arc::new(BackendLockStore::new(backend.clone()));
    let audit = Arc::new(BufferLog::new(256));
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(MockBackend::with_controls(
        "mock",
        MockControls::default(),
    )));

    let deps = OrchestratorDeps {
        backends: registry,
        store: PathwayStore::new(backend.clone()),
        rbac: Arc::new(RoleChecker::new(vec![pathway_user_role()])),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: Arc::new(CaDelegator::new(ca, locks.clone(), "test")),
        readiness: Arc::new(ImmediateReadiness),
        policy: PathwayPolicy::from_config(&config()).unwrap(),
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: Some(cfg),
    };
    Harness {
        orch: Orchestrator::new(deps),
        backend,
        locks,
        audit,
    }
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
async fn create_reaches_ready_then_get_list_delete() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);

    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    assert_eq!(pw.status, ComputeStatus::Ready);
    assert_eq!(pw.owner, "alice");
    assert!(pw.handle.is_some());
    assert_eq!(
        pw.connect.as_ref().unwrap().tunnel_key,
        format!("pathway/{}", pw.id)
    );

    // get + list are owner-scoped.
    assert_eq!(h.orch.get(&alice, &pw.id).await.unwrap().id, pw.id);
    assert_eq!(h.orch.list(&alice).await.unwrap().len(), 1);

    // delete tears down and removes the record.
    h.orch.delete(&alice, &pw.id).await.unwrap();
    assert!(h.orch.get(&alice, &pw.id).await.is_err());
    assert_eq!(h.orch.list(&alice).await.unwrap().len(), 0);
}

#[tokio::test]
async fn list_all_spans_every_owner() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let bob = owner("bob", &["pathway-user"]);

    let a = h.orch.create(&alice, req("mock")).await.unwrap();
    let b = h.orch.create(&bob, req("mock")).await.unwrap();

    // Owner-scoped list sees only one's own; list_all sees both.
    assert_eq!(h.orch.list(&alice).await.unwrap().len(), 1);
    let all = h.orch.list_all().await.unwrap();
    assert_eq!(all.len(), 2);
    let owners: std::collections::BTreeSet<_> = all.iter().map(|p| p.owner.as_str()).collect();
    assert!(owners.contains("alice") && owners.contains("bob"));
    let ids: std::collections::BTreeSet<_> = all.iter().map(|p| p.id.as_str()).collect();
    assert!(ids.contains(a.id.as_str()) && ids.contains(b.id.as_str()));
}

#[tokio::test]
async fn admin_terminate_tears_down_and_audits() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    assert_eq!(pw.status, ComputeStatus::Ready);

    h.orch.admin_terminate(&pw.id).await.unwrap();

    // Record is gone for everyone (owner and admin views).
    assert!(h.orch.list_all().await.unwrap().is_empty());
    assert_eq!(h.orch.list(&alice).await.unwrap().len(), 0);

    // A pathway.terminated audit event was emitted for this id.
    let events = h
        .audit
        .search(Some("pathway.terminated".into()), 16)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.fields.get("pathway").map(String::as_str) == Some(pw.id.as_str())),
        "expected a pathway.terminated event for {}",
        pw.id
    );
}

#[tokio::test]
async fn admin_terminate_unknown_id_is_not_found() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    assert!(matches!(
        h.orch.admin_terminate("ghost").await,
        Err(pw_errs::Error::NotFound(_))
    ));
}

#[tokio::test]
async fn live_config_change_tightens_cluster_quota_without_restart() {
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
    let root = pw_config::Root::from_yaml_str(ROOT).unwrap();
    let cfg = Arc::new(pw_config::ConfigHandle::new(root, MemoryBackend::new()));
    let h = build_with_config(cfg.clone());
    let alice = owner("alice", &["pathway-user"]);

    // First create succeeds (cap is 10, one live).
    let first = h.orch.create(&alice, req("mock")).await.unwrap();
    assert_eq!(first.status, ComputeStatus::Ready);

    // Tighten the cluster cap to 1 at runtime — applied live.
    let outcome = cfg
        .apply(pw_config::ConfigPatch {
            path: "pathways.max_total".into(),
            value: serde_json::json!(1),
        })
        .await
        .unwrap();
    assert_eq!(outcome, pw_config::ApplyOutcome::AppliedLive);

    // The next create is now rejected by the freshly-lowered cluster quota (1 live >= 1).
    let err = h.orch.create(&alice, req("mock")).await.unwrap_err();
    assert!(
        matches!(err, pw_errs::Error::Unavailable(_)),
        "expected cluster-quota Unavailable, got {err:?}"
    );
}

/// Build a harness whose orchestrator authorizes against a live `BackendRoleStore` checker, with a
/// policy that permits the `editor` role. Returns the store so a test can edit roles at runtime.
async fn build_with_store() -> (Harness, std::sync::Arc<BackendRoleStore>) {
    let backend: Arc<MemoryBackend> = MemoryBackend::new();
    let ca = Arc::new(CertAuthority::new("test", Encryptor::from_master(b"k").unwrap()).unwrap());
    let locks = Arc::new(BackendLockStore::new(backend.clone()));
    let audit = Arc::new(BufferLog::new(256));
    let store = BackendRoleStore::new(backend.clone(), vec![])
        .await
        .unwrap();
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(MockBackend::with_controls(
        "mock",
        MockControls::default(),
    )));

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

    let deps = OrchestratorDeps {
        backends: registry,
        store: PathwayStore::new(backend.clone()),
        rbac: store.checker(),
        locks: locks.clone(),
        audit: audit.clone(),
        delegator: Arc::new(CaDelegator::new(ca, locks.clone(), "test")),
        readiness: Arc::new(ImmediateReadiness),
        policy: PathwayPolicy::from_config(&cfg).unwrap(),
        proxy_addr: "proxy:443".into(),
        proxy_sni: "proxy".into(),
        readiness_timeout: Duration::from_millis(200),
        default_backend: Some("mock".into()),
        config: None,
    };
    (
        Harness {
            orch: Orchestrator::new(deps),
            backend,
            locks,
            audit,
        },
        store,
    )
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
        require_mfa: false,
    }
}

/// A role created through the (shared) store takes effect on orchestrator authorization decisions
/// with no restart — the point of the dynamic checker (Requirement 8.4).
#[tokio::test]
async fn store_role_edit_changes_orchestrator_authorization_live() {
    let (h, store) = build_with_store().await;
    let alice = owner("alice", &["editor"]);

    // Before the role exists in the store, creation is denied by default.
    assert!(matches!(
        h.orch.create(&alice, req("mock")).await,
        Err(pw_errs::Error::AccessDenied(_))
    ));

    // Grant the role through the store (as the admin console would)...
    store.put(editor_role()).await.unwrap();

    // ...and the very next create is authorized — no restart, same orchestrator instance.
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    assert_eq!(pw.status, ComputeStatus::Ready);

    // Deleting the role again revokes the access live.
    store.delete("editor").await.unwrap();
    assert!(matches!(
        h.orch.create(&alice, req("mock")).await,
        Err(pw_errs::Error::AccessDenied(_))
    ));
}

#[tokio::test]
async fn create_denied_without_role() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let nobody = owner("mallory", &["viewer"]); // no pathway-user role
    let err = h.orch.create(&nobody, req("mock")).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
}

#[tokio::test]
async fn create_rejected_for_unpermitted_backend() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    // policy permits only "mock"; "firecracker" is rejected by policy before any side effect.
    let err = h.orch.create(&alice, req("firecracker")).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::BadParameter(_)));
}

#[tokio::test]
async fn create_rejected_when_spec_exceeds_capability() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let mut r = req("mock");
    r.spec.network = NetworkMode::Vsock; // mock does not support Vsock
    let err = h.orch.create(&alice, r).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::BadParameter(_)));
}

#[tokio::test]
async fn provision_failure_marks_failed_and_returns_error() {
    let h = build(
        MockControls {
            fail_provision: true,
            ..Default::default()
        },
        Arc::new(ImmediateReadiness),
    );
    let alice = owner("alice", &["pathway-user"]);
    let err = h.orch.create(&alice, req("mock")).await.unwrap_err();
    assert!(err.to_string().contains("provision") || matches!(err, pw_errs::Error::Unavailable(_)));
    // The record persists in Failed (not a success, not deleted).
    let all = PathwayStore::new(h.backend.clone()).list().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].status, ComputeStatus::Failed);
}

#[tokio::test]
async fn readiness_timeout_marks_failed() {
    let h = build(MockControls::default(), Arc::new(NeverReady));
    let alice = owner("alice", &["pathway-user"]);
    let err = h.orch.create(&alice, req("mock")).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::Unavailable(_)));
    let all = PathwayStore::new(h.backend.clone()).list().await.unwrap();
    assert_eq!(all[0].status, ComputeStatus::Failed);
}

#[tokio::test]
async fn per_owner_quota_enforced() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    // max_per_owner = 2.
    h.orch.create(&alice, req("mock")).await.unwrap();
    h.orch.create(&alice, req("mock")).await.unwrap();
    let err = h.orch.create(&alice, req("mock")).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
}

#[tokio::test]
async fn locked_owner_cannot_create() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    h.locks
        .create(Lock {
            target: "alice".into(),
            reason: "t".into(),
            expires_at: None,
        })
        .await
        .unwrap();
    let alice = owner("alice", &["pathway-user"]);
    assert!(h.orch.create(&alice, req("mock")).await.is_err());
}

#[tokio::test]
async fn non_owner_get_is_generic_denial() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let bob = owner("bob", &["pathway-user"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    // Bob cannot see Alice's pathway; the denial does not disclose existence.
    let err = h.orch.get(&bob, &pw.id).await.unwrap_err();
    assert!(matches!(err, pw_errs::Error::AccessDenied(_)));
    // A genuinely missing id yields the same generic denial for a non-admin.
    let err2 = h.orch.get(&bob, "does-not-exist").await.unwrap_err();
    assert!(matches!(err2, pw_errs::Error::AccessDenied(_)));
}

#[tokio::test]
async fn admin_sees_and_deletes_any_pathway() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let admin = owner("root", &["admin"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    // Admin lists all and can delete another owner's pathway (Requirement 11.5).
    assert_eq!(h.orch.list(&admin).await.unwrap().len(), 1);
    h.orch.delete(&admin, &pw.id).await.unwrap();
    assert_eq!(h.orch.list(&alice).await.unwrap().len(), 0);
}

// --- background maintenance loops (Task 9) -----------------------------------------------------

/// Force a Pathway record's `expires_at` into the past.
async fn expire_record(store: &PathwayStore, id: &str) {
    let mut p = store.get(id).await.unwrap();
    p.expires_at = SystemTime::now() - Duration::from_secs(1);
    store.put(&p).await.unwrap();
}

#[tokio::test]
async fn reaper_reclaims_expired_pathway() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    let store = PathwayStore::new(h.backend.clone());

    // Not yet expired: reaper leaves it.
    h.orch.reap_once().await.unwrap();
    assert!(store.get(&pw.id).await.is_ok());

    // Once expired, the reaper tears it down and deletes the record (Req 12.1, 12.2).
    expire_record(&store, &pw.id).await;
    h.orch.reap_once().await.unwrap();
    assert!(store.get(&pw.id).await.is_err());
}

#[tokio::test]
async fn reaper_reclaims_failed_records() {
    // A provision failure leaves a Failed record; the reaper reclaims it.
    let h = build(
        MockControls {
            fail_provision: true,
            ..Default::default()
        },
        Arc::new(ImmediateReadiness),
    );
    let alice = owner("alice", &["pathway-user"]);
    let _ = h.orch.create(&alice, req("mock")).await;
    let store = PathwayStore::new(h.backend.clone());
    assert_eq!(store.list().await.unwrap().len(), 1);
    h.orch.reap_once().await.unwrap();
    assert_eq!(store.list().await.unwrap().len(), 0);
}

#[tokio::test]
async fn lock_enforcement_tears_down_owner_pathways() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    let store = PathwayStore::new(h.backend.clone());

    // No lock yet: enforcement leaves it.
    h.orch.enforce_locks_once().await.unwrap();
    assert!(store.get(&pw.id).await.is_ok());

    // Lock the owner: enforcement tears the Pathway down (Req 12.3).
    h.locks
        .create(Lock {
            target: "alice".into(),
            reason: "compromise".into(),
            expires_at: None,
        })
        .await
        .unwrap();
    h.orch.enforce_locks_once().await.unwrap();
    assert!(store.get(&pw.id).await.is_err());
}

#[tokio::test]
async fn reconcile_tears_down_orphaned_runtime() {
    let h = build(MockControls::default(), Arc::new(ImmediateReadiness));
    let alice = owner("alice", &["pathway-user"]);
    let pw = h.orch.create(&alice, req("mock")).await.unwrap();
    let store = PathwayStore::new(h.backend.clone());

    // Simulate a control-plane restart that lost track of the live handle: repoint the record's
    // handle at one the backend does not know, so backend.status reports Failed.
    let mut rec = store.get(&pw.id).await.unwrap();
    rec.handle = Some(pw_pathways::VmHandle::new("mock-orphan-999"));
    store.put(&rec).await.unwrap();

    h.orch.reconcile_once().await.unwrap();
    assert!(
        store.get(&pw.id).await.is_err(),
        "orphan should be reclaimed"
    );
}

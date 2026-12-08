use async_trait::async_trait;
use base64::Engine;
use parking_lot::Mutex;
use pw_audit::{events, AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{
    Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, Item, MemoryBackend, Mutation,
    PositionedWatch,
};
use pw_ca::{
    credential_origin, pem_to_der, CaType, CertAuthority, Encryptor, Issuer, JwtAppReq,
    JwtSigningRequest, RotationPhase, RotationPolicy, SshHostReq, SshUserReq, TlsCertReq,
};
use pw_errs::{Error, Result};
use pw_identity::Traits;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};
use tokio::sync::Barrier;

struct FaultBackend {
    inner: Arc<MemoryBackend>,
    armed: Mutex<Option<String>>,
    simultaneous_ledger_reads: Mutex<Option<(Arc<Barrier>, usize)>>,
}

impl FaultBackend {
    fn new(inner: Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            armed: Mutex::new(None),
            simultaneous_ledger_reads: Mutex::new(None),
        })
    }

    fn collide_next_ledger_reads(&self) {
        *self.simultaneous_ledger_reads.lock() = Some((Arc::new(Barrier::new(2)), 2));
    }

    fn fail_once(&self, operation_id: impl Into<String>) {
        *self.armed.lock() = Some(operation_id.into());
    }
}

#[async_trait]
impl Backend for FaultBackend {
    async fn create(&self, item: Item) -> Result<Item> {
        self.inner.create(item).await
    }
    async fn put(&self, item: Item) -> Result<Item> {
        self.inner.put(item).await
    }
    async fn get(&self, key: &str) -> Result<Item> {
        let snapshot = self.inner.get(key).await;
        if key == "/ca/tls/trust-ledger" {
            let barrier = {
                let mut gate = self.simultaneous_ledger_reads.lock();
                if let Some((barrier, remaining)) = gate.as_mut() {
                    let barrier = barrier.clone();
                    *remaining -= 1;
                    if *remaining == 0 { *gate = None; }
                    Some(barrier)
                } else { None }
            };
            if let Some(barrier) = barrier {
                tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await
                    .map_err(|_| Error::internal("second replica did not reach ledger"))?;
            }
        }
        snapshot
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        self.inner.delete_range(start, end).await
    }
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        self.inner.get_range(start, end, limit).await
    }
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item> {
        self.inner.compare_and_swap(expected, replace).await
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        self.inner.subscribe_after(prefix, cursor).await
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        let row = batch.writes.iter().find_map(|m| match m {
            pw_backend::Mutation::Put(item) if item.key.starts_with("/ca/operations/") => {
                serde_json::from_slice::<serde_json::Value>(&item.value).ok()
            }
            _ => None,
        });
        let claim = batch.writes.len() == 1 && row.is_some();
        let phase = row
            .as_ref()
            .and_then(|v| v.get("phase").and_then(|p| p.as_str()));
        let accepted_pending = phase == Some("pending")
            && row
                .as_ref()
                .and_then(|v| v.get("accepted").and_then(|a| a.as_bool()))
                == Some(true);
        let matches = self.armed.lock().as_deref().is_some_and(|needle| {
            (needle == "claim" && claim)
                || (needle == "pending-accept" && accepted_pending)
                || batch.operation_id.contains(needle)
        });
        if matches {
            self.armed.lock().take();
            return Err(Error::unavailable(format!(
                "injected backend failure at {}",
                batch.operation_id
            )));
        }
        let lose_response = self.armed.lock().as_deref() == Some("committed-response")
            && phase == Some("committed");
        let receipt = self.inner.conditional_batch(batch).await?;
        if lose_response {
            self.armed.lock().take();
            return Err(Error::unavailable(
                "injected lost conditional_batch response",
            ));
        }
        Ok(receipt)
    }
    async fn watermark(&self, checks: &[pw_backend::Condition]) -> Result<BackendWatermark> {
        self.inner.watermark(checks).await
    }
    async fn close(&self) -> Result<()> {
        self.inner.close().await
    }
}

struct FaultLog {
    inner: BackendLog,
    fail_kind: Mutex<Option<String>>,
    trigger: Mutex<Option<(Weak<CertAuthority>, CaType)>>,
    barrier: Mutex<Option<Arc<Barrier>>>,
    outcome_trigger: Mutex<Option<(Weak<CertAuthority>, CaType)>>,
}
impl FaultLog {
    fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner: BackendLog::new(backend),
            fail_kind: Mutex::new(None),
            trigger: Mutex::new(None),
            barrier: Mutex::new(None),
            outcome_trigger: Mutex::new(None),
        })
    }
    fn fail_once(&self, kind: &str) {
        *self.fail_kind.lock() = Some(kind.into());
    }
    fn trigger_rotation(&self, ca: Weak<CertAuthority>, ty: CaType) {
        *self.trigger.lock() = Some((ca, ty));
    }
    fn trigger_before_outcome(&self, ca: Weak<CertAuthority>, ty: CaType) {
        *self.outcome_trigger.lock() = Some((ca, ty));
    }
    fn set_barrier(&self, barrier: Arc<Barrier>) {
        *self.barrier.lock() = Some(barrier);
    }
}
#[async_trait]
impl Log for FaultLog {
    async fn emit(&self, e: AuditEvent) -> Result<AuditReceipt> {
        self.inner.emit(e).await
    }
    async fn stage(&self, i: AuditIntent, b: Batch) -> Result<BatchReceipt> {
        self.inner.stage(i, b).await
    }
    async fn accept(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.accept(r).await
    }
    async fn commit(&self, i: AuditIntent, b: Batch) -> Result<AuditReceipt> {
        if i.event.kind == "ca.rotation.prepared" {
            let barrier = self.barrier.lock().clone();
            if let Some(barrier) = barrier {
                barrier.wait().await;
            }
        }
        let fail = self.fail_kind.lock().as_deref() == Some(i.event.kind.as_str());
        if fail {
            self.fail_kind.lock().take();
            return Err(Error::unavailable("injected audit failure"));
        }
        let trigger = (i.event.kind == "cert.effect_authorized")
            .then(|| self.trigger.lock().take())
            .flatten();
        if i.event.kind == events::CERT_ISSUED || i.event.kind == "jwt.signed" {
            let trigger = self.outcome_trigger.lock().take();
            if let Some((weak, ty)) = trigger {
                if let Some(ca) = weak.upgrade() {
                    ca.rotate(ty, "outcome-interleaving", "test", Vec::new())
                        .await?;
                }
            }
        }
        let receipt = self.inner.commit(i, b).await?;
        if let Some((weak, ty)) = trigger {
            if let Some(ca) = weak.upgrade() {
                ca.rotate(ty, "interleaving-rotation", "test", Vec::new())
                    .await?;
            }
        }
        Ok(receipt)
    }
    async fn check_release(&self, r: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(r).await
    }
    fn is_bound_to(&self, b: &dyn Backend) -> bool {
        self.inner.is_bound_to(b)
    }
    async fn search(&self, k: Option<String>, n: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(k, n).await
    }
}

async fn fixture() -> Result<(Arc<CertAuthority>, Arc<FaultBackend>, Arc<FaultLog>)> {
    fixture_with_policy(RotationPolicy::default()).await
}

async fn fixture_with_policy(
    policy: RotationPolicy,
) -> Result<(Arc<CertAuthority>, Arc<FaultBackend>, Arc<FaultLog>)> {
    let backend = FaultBackend::new(MemoryBackend::new());
    let log = FaultLog::new(backend.clone());
    let ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
    Ok((ca, backend, log))
}

async fn load_fixture_ca(
    backend: Arc<FaultBackend>,
    log: Arc<FaultLog>,
    policy: RotationPolicy,
) -> Result<Arc<CertAuthority>> {
    Ok(Arc::new(
        CertAuthority::load_or_init_with_policy(
            "operations",
            Encryptor::from_master(b"operations")?,
            backend,
            log,
            policy,
        )
        .await?,
    ))
}
fn tls(op: &str, user: &str) -> TlsCertReq {
    TlsCertReq {
        operation_id: op.into(),
        actor: "test".into(),
        username: user.into(),
        roles: vec!["reader".into()],
        traits: Traits::default(),
        cluster: "operations".into(),
        ttl: Duration::from_secs(300),
        expires: None,
        renewable: false,
        bot_name: None,
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        mfa_verified: false,
        host_binding: None,
        checks: Vec::new(),
    }
}
fn ssh_user(op: &str) -> SshUserReq {
    SshUserReq {
        operation_id: op.into(),
        actor: "test".into(),
        username: "alice".into(),
        principals: vec!["alice".into()],
        ttl: Duration::from_secs(300),
        expires: None,
        checks: Vec::new(),
    }
}
fn ssh_host(op: &str) -> SshHostReq {
    SshHostReq {
        operation_id: op.into(),
        actor: "test".into(),
        node_name: "node".into(),
        principals: vec!["node".into()],
        ttl: Duration::from_secs(300),
        expires: None,
        checks: Vec::new(),
    }
}
fn jwt(op: &str) -> JwtAppReq {
    JwtAppReq {
        operation_id: op.into(),
        actor: "test".into(),
        username: "alice".into(),
        roles: vec!["reader".into()],
        traits: Traits::default(),
        app_name: "app".into(),
        session_id: "session".into(),
        audience: "aud".into(),
        ttl: Duration::from_secs(300),
        expires: None,
        checks: Vec::new(),
    }
}

async fn phase_credential(ca: &CertAuthority, class: CaType, operation: &str) -> Result<String> {
    match class {
        CaType::Tls => Ok(ca.issue_tls(tls(operation, "alice")).await?.cert_pem),
        CaType::Ssh => Ok(ca.issue_ssh_user(ssh_user(operation)).await?.cert_pem),
        CaType::Jwt => Ok(ca.issue_jwt_app(jwt(operation)).await?.0),
    }
}

fn verify_recording_material(class: CaType, credential: &str, keys: &[String]) -> Result<()> {
    match class {
        CaType::Tls => {
            pw_identity::TransportContext::from_verified_der(&pem_to_der(credential)?, keys, None)
                .map(|_| ())
        }
        CaType::Ssh => {
            let fingerprints = keys
                .iter()
                .map(|key| {
                    ssh_key::PublicKey::from_openssh(key)
                        .map(|key| key.fingerprint(ssh_key::HashAlg::Sha256))
                        .map_err(|_| Error::access_denied("invalid SSH verification key"))
                })
                .collect::<Result<Vec<_>>>()?;
            let certificate = ssh_key::Certificate::from_openssh(credential)
                .map_err(|_| Error::access_denied("invalid SSH certificate"))?;
            let now = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| Error::access_denied("invalid SSH verification time"))?
                .as_secs();
            certificate
                .validate_at(now, &fingerprints)
                .map_err(|_| Error::access_denied("SSH verification denied"))
        }
        CaType::Jwt => {
            let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
            validation.set_audience(&["aud"]);
            validation.set_issuer(&["operations"]);
            for key in keys {
                let key = jsonwebtoken::DecodingKey::from_ec_pem(key.as_bytes())
                    .map_err(|_| Error::access_denied("invalid JWT verification key"))?;
                if jsonwebtoken::decode::<serde_json::Value>(credential, &key, &validation).is_ok()
                {
                    return Ok(());
                }
            }
            Err(Error::access_denied("JWT verification denied"))
        }
    }
}

async fn verify_live_credential(ca: &CertAuthority, class: CaType, credential: &str) -> Result<()> {
    let view = ca.trust_view(class).await?.into_signed().verify(
        &ca.recovery_anchor().await?,
        "operations",
        class,
        SystemTime::now(),
    )?;
    if class == CaType::Jwt {
        ca.jwt_signer()
            .await?
            .verify::<serde_json::Value>(credential, "aud")
            .await
            .map(|_| ())
    } else {
        view.check(SystemTime::now())?;
        verify_recording_material(class, credential, view.public_keys())
    }
}

async fn pass_deadline(deadline: SystemTime) {
    if let Ok(remaining) = deadline.duration_since(SystemTime::now()) {
        tokio::time::sleep(remaining + Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn concurrent_replica_trust_views_retry_ledger_revision_collision() -> Result<()> {
    let (ca1, backend, log) = fixture().await?;
    let ca2 = load_fixture_ca(backend.clone(), log, RotationPolicy::default()).await?;
    backend.collide_next_ledger_reads();
    let (first, second) = tokio::join!(ca1.trust_view(CaType::Tls), ca2.trust_view(CaType::Tls));
    let (first, second) = (first?.into_signed(), second?.into_signed());
    backend.collide_next_ledger_reads();
    let (a, b) = tokio::join!(
        ca1.acknowledge_trust(first, "replica-a", "system", vec![]),
        ca2.acknowledge_trust(second, "replica-b", "system", vec![]),
    );
    a?;
    b?;
    ca1.prepare_rotation(CaType::Tls, "rotate-after-acks", "test", vec![]).await?;
    let mut pending = ca1.rotation_status(CaType::Tls).await?.pending_consumers;
    pending.sort();
    assert_eq!(pending, ["replica-a", "replica-b"]);
    Ok(())
}

#[tokio::test]
async fn retirement_survives_faults_and_restart_without_extending_live_authority() -> Result<()> {
    let policy = RotationPolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )?;
    for class in [CaType::Tls, CaType::Ssh, CaType::Jwt] {
        let (mut ca, backend, log) = fixture_with_policy(policy).await?;
        let old_credential = phase_credential(&ca, class, "old-credential").await?;
        let old_view = ca.trust_view(class).await?;
        ca.acknowledge_trust(old_view.as_signed().clone(), "offline", "test", Vec::new())
            .await?;
        ca.prepare_rotation(class, "retirement", "test", Vec::new())
            .await?;
        let prepared = ca.trust_view(class).await?;
        let cutoff = prepared
            .overlap_deadline()
            .ok_or_else(|| Error::internal("prepared cutoff absent"))?;
        let staged_generation = prepared
            .prepared_generation()
            .ok_or_else(|| Error::internal("staged generation absent"))?;
        assert!(ca
            .recording_verifier()
            .public_key(class, staged_generation, "staged-read", "test", Vec::new())
            .await
            .is_err());
        assert!(ca
            .commit_rotation(class, "retirement", "test", Vec::new())
            .await
            .is_err());
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Prepared
        );
        assert_eq!(
            ca.trust_view(class).await?.public_keys(),
            old_view.public_keys()
        );
        pass_deadline(old_view.valid_until()).await;
        log.fail_once("ca.rotation.phase_changed");
        assert!(ca
            .commit_rotation(class, "retirement", "test", Vec::new())
            .await
            .is_err());
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Prepared
        );
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        ca.commit_rotation(class, "retirement", "test", Vec::new())
            .await?;
        let new_credential = phase_credential(&ca, class, "new-credential").await?;
        let committed = ca.trust_view(class).await?;
        assert_eq!(committed.overlap_deadline(), Some(cutoff));
        verify_live_credential(&ca, class, &old_credential).await?;
        verify_live_credential(&ca, class, &new_credential).await?;
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Committed
        );
        pass_deadline(cutoff).await;
        // No reconciler has run: the durable phase still says Committed, but old authority is dead.
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Committed
        );
        assert!(committed.check(SystemTime::now()).is_err());
        assert!(verify_live_credential(&ca, class, &old_credential)
            .await
            .is_err());
        verify_live_credential(&ca, class, &new_credential).await?;
        log.fail_once("ca.rotation.phase_changed");
        assert!(ca.reconcile_rotations().await.is_err());
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        assert_eq!(
            ca.rotation_status(class).await?.overlap_deadline,
            Some(cutoff)
        );
        assert!(verify_live_credential(&ca, class, &old_credential)
            .await
            .is_err());
        ca.reconcile_rotations().await?;
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Retiring
        );
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        let cleanup = ca
            .rotation_status(class)
            .await?
            .cleanup_deadline
            .ok_or_else(|| Error::internal("cleanup deadline absent"))?;
        pass_deadline(cleanup).await;
        log.fail_once("ca.rotation.phase_changed");
        assert!(ca.reconcile_rotations().await.is_err());
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Retiring
        );
        assert!(verify_live_credential(&ca, class, &old_credential)
            .await
            .is_err());
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        ca.reconcile_rotations().await?;
        ca = load_fixture_ca(backend.clone(), log.clone(), policy).await?;
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Retired
        );
        assert_eq!(
            ca.rotation_status(class).await?.overlap_deadline,
            Some(cutoff)
        );
        assert!(verify_live_credential(&ca, class, &old_credential)
            .await
            .is_err());
        verify_live_credential(&ca, class, &new_credential).await?;
        let historical = ca
            .recording_verifier()
            .public_key(
                class,
                old_view.generation(),
                "recording-read",
                "test",
                Vec::new(),
            )
            .await?;
        verify_recording_material(class, &old_credential, &[historical])?;
    }
    Ok(())
}

#[tokio::test]
async fn preparation_rejects_cutoff_before_any_issued_view_including_cached_jwt() -> Result<()> {
    let policy = RotationPolicy::new(
        Duration::from_secs(1),
        Duration::from_secs(1),
        Duration::from_secs(3600),
    )?;
    for class in [CaType::Tls, CaType::Ssh, CaType::Jwt] {
        let (ca, _, _) = fixture_with_policy(policy).await?;
        let _cached_jwt = if class == CaType::Jwt {
            Some(ca.jwt_signer().await?)
        } else {
            ca.trust_view(class).await?;
            None
        };
        assert!(ca
            .prepare_rotation(class, "too-early", "test", Vec::new())
            .await
            .is_err());
        assert_eq!(
            ca.rotation_status(class).await?.phase,
            RotationPhase::Stable
        );
    }
    Ok(())
}

#[tokio::test]
async fn prepared_old_only_deadline_is_fixed_across_views_and_restart() -> Result<()> {
    let policy = RotationPolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(1),
    )?;
    let (mut ca, backend, log) = fixture_with_policy(policy).await?;
    ca.prepare_rotation(CaType::Tls, "fixed-old-only", "test", Vec::new())
        .await?;
    let first = ca.trust_view(CaType::Tls).await?;
    let status = ca.rotation_status(CaType::Tls).await?;
    let old_only_until = status
        .old_only_until
        .ok_or_else(|| Error::internal("old-only deadline absent"))?;
    assert_eq!(first.valid_until(), old_only_until);
    assert!(first
        .prepared_public_keys()
        .iter()
        .all(|key| !first.public_keys().contains(key)));
    let second = ca.trust_view(CaType::Tls).await?;
    assert_eq!(second.valid_until(), old_only_until);
    ca = load_fixture_ca(backend, log, policy).await?;
    assert_eq!(
        ca.rotation_status(CaType::Tls).await?.old_only_until,
        Some(old_only_until)
    );
    let restarted = ca.trust_view(CaType::Tls).await?;
    assert_eq!(restarted.valid_until(), old_only_until);
    ca.commit_rotation(CaType::Tls, "fixed-old-only", "test", Vec::new())
        .await?;
    let committed = ca.trust_view(CaType::Tls).await?;
    assert!(committed.valid_until() > old_only_until);
    Ok(())
}
#[tokio::test]
async fn expired_preparation_can_recover_without_trusting_retired_live_roots() -> Result<()> {
    // Keep the initial trust snapshot live while parallel package tests perform setup; the
    // three-second rotation overlap still expires deterministically before its two-second TTL.
    let policy = RotationPolicy::new(
        Duration::from_secs(3),
        Duration::from_secs(1),
        Duration::from_secs(2),
    )?;
    let (ca, backend, log) = fixture_with_policy(policy).await?;
    let old_credential = phase_credential(&ca, CaType::Tls, "old-source").await?;
    let old_view = ca.trust_view(CaType::Tls).await?;
    let anchor = ca.recovery_anchor().await?;
    ca.acknowledge_trust(old_view.as_signed().clone(), "offline", "test", Vec::new())
        .await?;
    ca.prepare_rotation(CaType::Tls, "offline-rotation", "test", Vec::new())
        .await?;
    let cutoff = ca
        .rotation_status(CaType::Tls)
        .await?
        .overlap_deadline
        .ok_or_else(|| Error::internal("prepared cutoff absent"))?;
    pass_deadline(cutoff).await;
    let ca = load_fixture_ca(backend, log, policy).await?;
    assert!(ca.trust_view(CaType::Tls).await.is_err());
    assert!(
        phase_credential(&ca, CaType::Tls, "expired-prepared-source")
            .await
            .is_err()
    );
    assert_eq!(ca.recovery_anchor().await?, anchor);
    let recovery = ca
        .issue_recovery_tls(pw_ca::RecoveryTlsReq {
            operation_id: "independent-recovery-source".into(),
            actor: "test".into(),
            name: "offline".into(),
            dns_names: Vec::new(),
            ttl: Duration::from_secs(60),
            checks: Vec::new(),
        })
        .await?;
    let der = pem_to_der(&recovery.cert_pem)?;
    pw_identity::TransportContext::from_verified_der(&der, std::slice::from_ref(&anchor), None)?;
    assert!(
        pw_identity::TransportContext::from_verified_der(&der, old_view.public_keys(), None)
            .is_err()
    );
    assert_eq!(
        pw_identity::parse_cert_der(&der)?.identity.roles,
        ["ca-recovery"]
    );
    ca.reconcile_rotations().await?;
    let current = ca.trust_view(CaType::Tls).await?;
    let retired_root = old_view
        .public_keys()
        .first()
        .ok_or_else(|| Error::internal("old TLS root absent"))?;
    assert!(current
        .clone()
        .into_signed()
        .verify(retired_root, "operations", CaType::Tls, SystemTime::now(),)
        .is_err());
    current
        .into_signed()
        .verify(&anchor, "operations", CaType::Tls, SystemTime::now())?;
    assert!(verify_live_credential(&ca, CaType::Tls, &old_credential)
        .await
        .is_err());
    let recovered = phase_credential(&ca, CaType::Tls, "recovered-source").await?;
    verify_live_credential(&ca, CaType::Tls, &recovered).await?;
    Ok(())
}

#[tokio::test]
async fn operation_id_is_single_use_and_payload_bound() -> Result<()> {
    let (ca, _, _) = fixture().await?;
    let first = ca.issue_tls(tls("tls-op", "alice")).await?;
    assert!(matches!(
        ca.issue_tls(tls("tls-op", "alice")).await,
        Err(Error::Indeterminate(_))
    ));
    assert!(matches!(
        ca.issue_tls(tls("tls-op", "bob")).await,
        Err(Error::AlreadyExists(_))
    ));
    let first = (first.cert_pem, first.key_pem);
    let ssh = ca.issue_ssh_user(ssh_user("ssh-op")).await?;
    assert!(matches!(
        ca.issue_ssh_user(ssh_user("ssh-op")).await,
        Err(Error::Indeterminate(_))
    ));
    assert!(matches!(
        ca.issue_ssh_user(SshUserReq {
            username: "bob".into(),
            ..ssh_user("ssh-op")
        })
        .await,
        Err(Error::AlreadyExists(_))
    ));
    let host = ca.issue_ssh_host(ssh_host("host-op")).await?;
    assert!(matches!(
        ca.issue_ssh_host(ssh_host("host-op")).await,
        Err(Error::Indeterminate(_))
    ));
    assert!(matches!(
        ca.issue_ssh_host(SshHostReq {
            node_name: "other".into(),
            ..ssh_host("host-op")
        })
        .await,
        Err(Error::AlreadyExists(_))
    ));
    let (token, _) = ca.issue_jwt_app(jwt("jwt-op")).await?;
    assert!(matches!(
        ca.issue_jwt_app(jwt("jwt-op")).await,
        Err(Error::Indeterminate(_))
    ));
    assert!(matches!(
        ca.issue_jwt_app(JwtAppReq {
            audience: "other".into(),
            ..jwt("jwt-op")
        })
        .await,
        Err(Error::AlreadyExists(_))
    ));
    assert!(
        !first.0.is_empty()
            && !ssh.cert_pem.is_empty()
            && !host.cert_pem.is_empty()
            && !token.is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn backend_claim_failure_preserves_pending_for_safe_resume() -> Result<()> {
    let (ca, backend, _) = fixture().await?;
    backend.fail_once("claim");
    assert!(matches!(
        ca.issue_tls(tls("claim-fault", "alice")).await,
        Err(Error::Unavailable(_))
    ));
    let status = ca.operation_status("claim-fault", "test").await?;
    assert!(matches!(status.state, pw_ca::CaOperationState::Pending));
    let pair = ca.issue_tls(tls("claim-fault", "alice")).await?;
    assert!(!pair.cert_pem.is_empty());
    Ok(())
}

#[tokio::test]
async fn backend_audit_preparation_failure_replays_pending_safely() -> Result<()> {
    let (ca, backend, _) = fixture().await?;
    backend.fail_once("pending-accept");
    assert!(ca.issue_tls(tls("prepare-fault", "alice")).await.is_err());
    let pending = ca.operation_status("prepare-fault", "test").await?;
    assert!(matches!(pending.state, pw_ca::CaOperationState::Pending));
    let pair = ca.issue_tls(tls("prepare-fault", "alice")).await?;
    assert!(!pair.cert_pem.is_empty());
    let reloaded = CertAuthority::load_or_init(
        "operations",
        Encryptor::from_master(b"operations")?,
        backend.clone(),
        Arc::new(pw_audit::BackendLog::new(backend)),
    )
    .await?;
    assert!(matches!(
        reloaded
            .operation_status("prepare-fault", "test")
            .await?
            .state,
        pw_ca::CaOperationState::Committed
    ));
    Ok(())
}
#[tokio::test]
async fn operation_status_is_actor_bound_and_secret_free() -> Result<()> {
    let (ca, _, _) = fixture().await?;
    let pair = ca.issue_tls(tls("status-op", "alice")).await?;
    let status = ca.operation_status("status-op", "test").await?;
    assert_eq!(status.operation_id, "status-op");
    assert_eq!(status.actor, "test");
    assert!(matches!(status.state, pw_ca::CaOperationState::Committed));
    let expected =
        hex::encode(ring::digest::digest(&ring::digest::SHA256, pair.cert_pem.as_bytes()).as_ref());
    assert_eq!(status.result_hash.as_deref(), Some(expected.as_str()));
    assert_eq!(
        status.public_certificate.as_deref(),
        Some(pair.cert_pem.as_str())
    );
    assert!(ca.operation_status("status-op", "other").await.is_err());
    Ok(())
}

#[tokio::test]
async fn committed_public_status_survives_restart() -> Result<()> {
    let (ca, backend, _) = fixture().await?;
    let pair = ca.issue_tls(tls("restart-status", "alice")).await?;
    drop(ca);
    let reloaded = CertAuthority::load_or_init(
        "operations",
        Encryptor::from_master(b"operations")?,
        backend.clone(),
        Arc::new(pw_audit::BackendLog::new(backend)),
    )
    .await?;
    let status = reloaded.operation_status("restart-status", "test").await?;
    assert!(matches!(status.state, pw_ca::CaOperationState::Committed));
    assert_eq!(
        status.public_certificate.as_deref(),
        Some(pair.cert_pem.as_str())
    );
    assert!(status.release_ref.is_some());
    Ok(())
}

#[tokio::test]
async fn committed_outcome_response_loss_is_public_and_nonreplayable() -> Result<()> {
    let (ca, backend, _) = fixture().await?;
    backend.fail_once("committed-response");
    assert!(matches!(
        ca.issue_tls(tls("lost-response", "alice")).await,
        Err(Error::Unavailable(_))
    ));
    let status = ca.operation_status("lost-response", "test").await?;
    assert!(matches!(status.state, pw_ca::CaOperationState::Committed));
    assert!(status.public_certificate.is_some());
    drop(ca);
    let reloaded = CertAuthority::load_or_init(
        "operations",
        Encryptor::from_master(b"operations")?,
        backend.clone(),
        Arc::new(pw_audit::BackendLog::new(backend)),
    )
    .await?;
    assert!(matches!(
        reloaded.issue_tls(tls("lost-response", "alice")).await,
        Err(Error::Indeterminate(_))
    ));
    Ok(())
}
#[tokio::test]
async fn failed_issue_outcome_cannot_retry_or_emit_success() -> Result<()> {
    let (ca, _, log) = fixture().await?;
    log.fail_once(events::CERT_ISSUED);
    assert!(matches!(
        ca.issue_tls(tls("failed", "alice")).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        ca.issue_tls(tls("failed", "alice")).await,
        Err(Error::Indeterminate(_))
    ));
    let events = log.search(Some(events::CERT_ISSUED.into()), 100).await?;
    assert!(events.is_empty());
    Ok(())
}

#[tokio::test]
async fn app_jwt_has_operation_bound_jti() -> Result<()> {
    let (ca, _, _) = fixture().await?;
    let (token, _) = ca.issue_jwt_app(jwt("jti-op")).await?;
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| Error::internal("JWT claims decode"))?;
    let claims: pw_ca::AppJwtClaims =
        serde_json::from_slice(&claims).map_err(|_| Error::internal("JWT claims json"))?;
    assert!(!claims.jti.is_empty());
    let status = ca.operation_status("jti-op", "test").await?;
    assert_eq!(Some(claims.jti.as_str()), status.credential_id.as_deref());
    assert!(!claims.jti.is_empty());
    Ok(())
}

#[tokio::test]
async fn failed_genesis_does_not_regenerate_on_reload() -> Result<()> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let log = FaultLog::new(backend.clone());
    log.fail_once("ca.genesis");
    assert!(CertAuthority::load_or_init(
        "genesis",
        Encryptor::from_master(b"g")?,
        backend.clone(),
        log.clone()
    )
    .await
    .is_err());
    let healthy = FaultLog::new(backend.clone());
    assert!(CertAuthority::load_or_init(
        "genesis",
        Encryptor::from_master(b"g")?,
        backend,
        healthy
    )
    .await
    .is_err());
    Ok(())
}

#[tokio::test]
async fn failed_rotation_preserves_keys_live_and_reload() -> Result<()> {
    for ty in [CaType::Tls, CaType::Ssh, CaType::Jwt] {
        let (ca, backend, log) = fixture().await?;
        let before = ca.ca_certs(ty).await?;
        log.fail_once("ca.rotation.prepared");
        assert!(ca
            .rotate(ty, "rotate-fail", "test", Vec::new())
            .await
            .is_err());
        assert_eq!(ca.ca_certs(ty).await?, before);
        assert!(ca
            .rotate(ty, "rotate-fail", "test", Vec::new())
            .await
            .is_err());
        let healthy_backend = backend.clone();
        let reload = CertAuthority::load_or_init(
            "operations",
            Encryptor::from_master(b"operations")?,
            healthy_backend,
            FaultLog::new(backend.clone()),
        )
        .await?;
        assert_eq!(reload.ca_certs(ty).await?, before);
    }
    Ok(())
}

#[tokio::test]
async fn mismatched_backend_is_denied_without_writes() -> Result<()> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let other: Arc<dyn Backend> = MemoryBackend::new();
    let log = FaultLog::new(other);
    assert!(CertAuthority::load_or_init(
        "cross",
        Encryptor::from_master(b"x")?,
        backend.clone(),
        log
    )
    .await
    .is_err());
    assert!(matches!(
        backend.get("/ca/genesis").await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn competing_rotation_invalidates_inflight_issue_for_each_class() -> Result<()> {
    for ty in [CaType::Tls, CaType::Ssh, CaType::Jwt] {
        for before_outcome in [false, true] {
            let (ca, _, log) = fixture().await?;
            if before_outcome {
                log.trigger_before_outcome(Arc::downgrade(&ca), ty);
            } else {
                log.trigger_rotation(Arc::downgrade(&ca), ty);
            }
            let result = match ty {
                CaType::Tls => ca.issue_tls(tls("race", "alice")).await.map(|_| ()),
                CaType::Ssh => ca.issue_ssh_host(ssh_host("race")).await.map(|_| ()),
                CaType::Jwt => ca.issue_jwt_app(jwt("race")).await.map(|_| ()),
            };
            assert!(result.is_err());
            assert!(log
                .search(Some(events::CERT_ISSUED.into()), 100)
                .await?
                .is_empty());
            let fresh = match ty {
                CaType::Tls => ca.issue_tls(tls("fresh", "alice")).await.map(|_| ()),
                CaType::Ssh => ca.issue_ssh_host(ssh_host("fresh")).await.map(|_| ()),
                CaType::Jwt => ca.issue_jwt_app(jwt("fresh")).await.map(|_| ()),
            };
            assert!(fresh.is_ok());
        }
    }
    Ok(())
}

#[tokio::test]
async fn concurrent_preparation_accepts_once_without_activating_key() -> Result<()> {
    for ty in [CaType::Tls, CaType::Ssh, CaType::Jwt] {
        let (ca, backend, log) = fixture().await?;
        let replica = CertAuthority::load_or_init(
            "operations",
            Encryptor::from_master(b"operations")?,
            backend,
            log.clone(),
        )
        .await?;
        let before = ca.ca_certs(ty).await?;
        log.set_barrier(Arc::new(Barrier::new(2)));
        let (ra, rb) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                ca.rotate(ty, "r1", "a", Vec::new()),
                replica.rotate(ty, "r2", "b", Vec::new()),
            )
        })
        .await
        .map_err(|_| Error::unavailable("competing preparation deadline"))?;
        log.barrier.lock().take();
        assert_eq!(usize::from(ra.is_ok()) + usize::from(rb.is_ok()), 1);
        let prepared = ca.trust_view(ty).await?;
        assert_eq!(prepared.public_keys(), before);
        let operation = prepared.as_signed().operation_id.clone();
        ca.commit_rotation(ty, &operation, "test", Vec::new())
            .await?;
        let committed = ca.trust_view(ty).await?;
        assert_eq!(
            committed.public_keys().first(),
            prepared.prepared_public_keys().first()
        );
        assert!(before
            .iter()
            .all(|key| committed.public_keys().contains(key)));
    }
    Ok(())
}
struct FlippingClaims {
    calls: AtomicUsize,
}
impl Serialize for FlippingClaims {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let value = if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            "first"
        } else {
            "changed"
        };
        let mut state = serializer.serialize_struct("FlippingClaims", 1)?;
        state.serialize_field("value", value)?;
        state.end()
    }
}

#[tokio::test]
async fn jwt_signer_binds_claims_once_and_verifies_signature() -> Result<()> {
    let (ca, _, log) = fixture().await?;
    let signer = ca.jwt_signer().await?;
    let claims = FlippingClaims {
        calls: AtomicUsize::new(0),
    };
    let request = || JwtSigningRequest {
        operation_id: "signed",
        actor: "test",
        resource: "app",
        claims: &claims,
        checks: Vec::new(),
        expires: None,
    };
    let signed = signer.sign(request()).await?;
    assert_eq!(claims.calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        signer.sign(request()).await,
        Err(Error::AlreadyExists(_))
    ));
    assert!(matches!(
        signer
            .sign(JwtSigningRequest {
                operation_id: "signed",
                actor: "test",
                resource: "app",
                claims: &serde_json::json!({"value":"first"}),
                checks: Vec::new(),
                expires: None
            })
            .await,
        Err(Error::Indeterminate(_))
    ));
    assert!(matches!(
        signer
            .sign(JwtSigningRequest {
                operation_id: "signed",
                actor: "test",
                resource: "app",
                claims: &serde_json::json!({"value":"other"}),
                checks: Vec::new(),
                expires: None
            })
            .await,
        Err(Error::AlreadyExists(_))
    ));
    let public = ca.ca_certs(CaType::Jwt).await?.remove(0);
    let key = jsonwebtoken::DecodingKey::from_ec_pem(public.as_bytes())
        .map_err(|_| Error::internal("jwt key"))?;
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.validate_exp = false;
    validation.required_spec_claims.clear();
    jsonwebtoken::decode::<serde_json::Value>(&signed.token, &key, &validation)
        .map_err(|_| Error::access_denied("JWT signature invalid"))?;
    assert!(log.search(Some("jwt.signed".into()), 10).await?.len() == 1);
    Ok(())
}

#[tokio::test]
async fn jwt_signer_failures_and_rotation_fence_handle() -> Result<()> {
    let (ca, _, log) = fixture().await?;
    let signer = ca.jwt_signer().await?;
    log.fail_once("jwt.signed");
    let claims = serde_json::json!({"value":"x"});
    let req = || JwtSigningRequest {
        operation_id: "failed-sign",
        actor: "test",
        resource: "app",
        claims: &claims,
        checks: Vec::new(),
        expires: None,
    };
    assert!(matches!(
        signer.sign(req()).await,
        Err(Error::Unavailable(_))
    ));
    assert!(matches!(
        signer.sign(req()).await,
        Err(Error::Indeterminate(_))
    ));
    log.trigger_before_outcome(Arc::downgrade(&ca), CaType::Jwt);
    assert!(matches!(
        signer
            .sign(JwtSigningRequest {
                operation_id: "stale-sign",
                actor: "test",
                resource: "app",
                claims: &claims,
                checks: Vec::new(),
                expires: None
            })
            .await,
        Err(Error::AlreadyExists(_))
    ));
    assert!(log.search(Some("jwt.signed".into()), 10).await?.is_empty());
    Ok(())
}
#[tokio::test]
async fn ssh_serial_is_stable_in_committed_status() -> Result<()> {
    let (ca, _, _) = fixture().await?;
    let pair = ca.issue_ssh_user(ssh_user("ssh-serial")).await?;
    let cert = ssh_key::Certificate::from_openssh(&pair.cert_pem)
        .map_err(|_| Error::internal("SSH certificate decode"))?;
    let status = ca.operation_status("ssh-serial", "test").await?;
    assert_eq!(
        status.public_certificate.as_deref(),
        Some(pair.cert_pem.as_str())
    );
    let durable = status
        .credential_id
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| Error::internal("missing SSH credential serial"))?;
    assert_eq!(cert.serial(), durable);
    assert!(status.credential_id.is_some());
    Ok(())
}

#[tokio::test]
async fn tls_serial_matches_durable_credential_identity() -> Result<()> {
    let (ca, _, _) = fixture().await?;
    let pair = ca.issue_tls(tls("tls-serial", "alice")).await?;
    let der = pw_ca::pem_to_der(&pair.cert_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)
        .map_err(|error| Error::internal(format!("TLS certificate decode: {error}")))?;
    let status = ca.operation_status("tls-serial", "test").await?;
    assert_eq!(status.credential_id, Some(hex::encode(cert.raw_serial())));
    Ok(())
}

#[tokio::test]
async fn repeated_derivation_preserves_forwardable_revocation_authority() -> Result<()> {
    let (ca, backend, _) = fixture().await?;
    let ancestor = pw_locks::revocation::subject_key("bob");
    let mut authority = vec![
        pw_backend::Condition::Absent {
            key: pw_locks::revocation::subject_key("alice"),
        },
        pw_backend::Condition::Absent {
            key: ancestor.clone(),
        },
    ];
    for generation in 0..4 {
        let mut request = tls(&format!("bounded-authority-{generation}"), "alice");
        // Source, role, and final admission can each carry the same predicates.
        for _ in 0..3 {
            request.checks.extend(authority.clone());
        }
        let pair = ca.issue_tls(request).await?;
        let der = pem_to_der(&pair.cert_pem)?;
        assert!(
            der.len() <= pw_identity::forwarded::MAX_CERT_LEN,
            "derived certificate exceeds the production forwarded identity limit"
        );
        let identity = pw_identity::parse_cert_der(&der)?;
        authority = identity.account_authority()?.to_vec();
    }
    backend.watermark(&authority).await?;
    backend
        .put(Item::new(ancestor, b"revoked".to_vec()))
        .await?;
    assert!(backend.watermark(&authority).await.is_err());
    Ok(())
}

#[tokio::test]
async fn expired_pending_proposal_becomes_permanent_failed_tombstone() -> Result<()> {
    let (ca, backend, log) = fixture().await?;
    backend.fail_once("pending-accept");
    let request = || TlsCertReq {
        ttl: Duration::from_secs(1),
        ..tls("expired-pending", "alice")
    };
    assert!(matches!(
        ca.issue_tls(request()).await,
        Err(Error::Unavailable(_))
    ));
    let key = format!(
        "/ca/operations/{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, b"expired-pending").as_ref(),)
    );
    let mut item = backend.get(&key).await?;
    let mut proposal: serde_json::Value = serde_json::from_slice(&item.value)
        .map_err(|error| Error::internal(format!("operation proposal decode: {error}")))?;
    assert_eq!(proposal["accepted"], false);
    // Restore a proposal whose frozen one-second authorization has already elapsed.
    // It is not accepted yet, so no accepted receipt or signed result is rewritten.
    let expired = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(1))
        .ok_or_else(|| Error::internal("test expiry underflow"))?;
    let created = expired
        .checked_sub(Duration::from_secs(1))
        .ok_or_else(|| Error::internal("test creation underflow"))?;
    proposal["created"] = serde_json::to_value(created)
        .map_err(|error| Error::internal(format!("creation encode: {error}")))?;
    proposal["expires"] = serde_json::to_value(expired)
        .map_err(|error| Error::internal(format!("expiry encode: {error}")))?;
    item.value = serde_json::to_vec(&proposal)
        .map_err(|error| Error::internal(format!("operation proposal encode: {error}")))?;
    backend.put(item).await?;
    assert!(matches!(
        ca.issue_tls(request()).await,
        Err(Error::AccessDenied(_))
    ));
    let failed = ca.operation_status("expired-pending", "test").await?;
    assert_eq!(failed.state, pw_ca::CaOperationState::Failed);
    assert!(failed.public_certificate.is_none());
    assert!(backend.get(&key).await?.expires.is_none());
    assert!(matches!(
        ca.issue_tls(request()).await,
        Err(Error::AccessDenied(_))
    ));
    assert!(log
        .search(Some(events::CERT_ISSUED.into()), 10)
        .await?
        .is_empty());
    Ok(())
}

#[tokio::test]
async fn credential_origin_accepts_real_tls_and_rejects_forged_bindings() -> Result<()> {
    let (ca, backend, log) = fixture().await?;
    let pair = ca.issue_tls(tls("origin-real", "alice")).await?;
    let der = pem_to_der(&pair.cert_pem)?;
    let fingerprint = hex::encode(ring::digest::digest(&ring::digest::SHA256, &der).as_ref());

    let origin = credential_origin(backend.as_ref(), log.as_ref(), &fingerprint).await?;
    assert_eq!(origin.operation_id, "origin-real");
    assert_eq!(
        origin.credential_id,
        ca.operation_status("origin-real", "test")
            .await?
            .credential_id
            .ok_or_else(|| Error::internal("missing TLS credential identity"))?
    );
    assert!(origin.expires > std::time::SystemTime::now());

    let unknown = hex::encode([0xabu8; 32]);
    assert!(matches!(
        credential_origin(backend.as_ref(), log.as_ref(), &unknown).await,
        Err(Error::NotFound(_)) | Err(Error::AccessDenied(_))
    ));

    let index_key = format!("/ca/credential-origins/{fingerprint}");
    let mut index = backend.get(&index_key).await?;
    let mut rewritten: serde_json::Value = serde_json::from_slice(&index.value)
        .map_err(|error| Error::internal(format!("origin index decode: {error}")))?;
    rewritten["operation_id"] = serde_json::Value::String("forged-operation".into());
    index.value = serde_json::to_vec(&rewritten)
        .map_err(|error| Error::internal(format!("origin index encode: {error}")))?;
    backend.put(index).await?;
    assert!(
        credential_origin(backend.as_ref(), log.as_ref(), &fingerprint)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn credential_origin_fences_index_and_operation_at_publication() -> Result<()> {
    for mutate_operation in [false, true] {
        let (ca, backend, log) = fixture().await?;
        let pair = ca
            .issue_tls(tls(
                if mutate_operation {
                    "origin-op-row"
                } else {
                    "origin-index-row"
                },
                "alice",
            ))
            .await?;
        let fingerprint = hex::encode(
            ring::digest::digest(&ring::digest::SHA256, &pem_to_der(&pair.cert_pem)?).as_ref(),
        );
        let origin = credential_origin(backend.as_ref(), log.as_ref(), &fingerprint).await?;
        let operation_key = format!(
            "/ca/operations/{}",
            hex::encode(
                ring::digest::digest(&ring::digest::SHA256, origin.operation_id.as_bytes(),)
                    .as_ref()
            )
        );
        let target = if mutate_operation {
            operation_key
        } else {
            format!("/ca/credential-origins/{fingerprint}")
        };
        let mut item = backend.get(&target).await?;
        item.value.extend_from_slice(b" ");
        backend.put(item).await?;
        let checks = origin.authority_conditions();
        assert!(matches!(
            backend
                .conditional_batch(Batch {
                    operation_id: format!("publication-fence-{mutate_operation}"),
                    checks,
                    writes: vec![Mutation::Put(Item::new(
                        format!("/ca/test-publication/{mutate_operation}"),
                        b"must-not-publish".to_vec(),
                    ))],
                })
                .await,
            Err(Error::AlreadyExists(_)) | Err(Error::AccessDenied(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn credential_origin_rejects_unaccepted_index_and_rewritten_certificate() -> Result<()> {
    let (ca, backend, log) = fixture().await?;
    let pair = ca.issue_tls(tls("origin-rewrite", "alice")).await?;
    let fingerprint = hex::encode(
        ring::digest::digest(&ring::digest::SHA256, &pem_to_der(&pair.cert_pem)?).as_ref(),
    );
    let index_key = format!("/ca/credential-origins/{fingerprint}");
    let mut index = backend.get(&index_key).await?;
    let mut record: serde_json::Value = serde_json::from_slice(&index.value)
        .map_err(|error| Error::internal(format!("origin index decode: {error}")))?;
    record["release_ref"]["phase"] = serde_json::Value::String("pending".into());
    index.value = serde_json::to_vec(&record)
        .map_err(|error| Error::internal(format!("origin index encode: {error}")))?;
    backend.put(index).await?;
    assert!(
        credential_origin(backend.as_ref(), log.as_ref(), &fingerprint)
            .await
            .is_err()
    );

    let (ca, backend, log) = fixture().await?;
    let pair = ca.issue_tls(tls("origin-cert-rewrite", "alice")).await?;
    let replacement = ca.issue_tls(tls("origin-cert-other", "alice")).await?;
    let fingerprint = hex::encode(
        ring::digest::digest(&ring::digest::SHA256, &pem_to_der(&pair.cert_pem)?).as_ref(),
    );
    let operation_key = format!(
        "/ca/operations/{}",
        hex::encode(ring::digest::digest(&ring::digest::SHA256, b"origin-cert-rewrite",).as_ref())
    );
    let mut operation = backend.get(&operation_key).await?;
    let mut record: serde_json::Value = serde_json::from_slice(&operation.value)
        .map_err(|error| Error::internal(format!("operation decode: {error}")))?;
    record["public_certificate"] = serde_json::Value::String(replacement.cert_pem);
    operation.value = serde_json::to_vec(&record)
        .map_err(|error| Error::internal(format!("operation encode: {error}")))?;
    backend.put(operation).await?;
    assert!(
        credential_origin(backend.as_ref(), log.as_ref(), &fingerprint)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn ssh_certificate_text_never_creates_tls_provenance() -> Result<()> {
    let (ca, backend, log) = fixture().await?;
    let ssh = ca.issue_ssh_user(ssh_user("ssh-looking-tls")).await?;
    let fingerprint =
        hex::encode(ring::digest::digest(&ring::digest::SHA256, ssh.cert_pem.as_bytes()).as_ref());
    assert!(
        credential_origin(backend.as_ref(), log.as_ref(), &fingerprint)
            .await
            .is_err()
    );
    Ok(())
}

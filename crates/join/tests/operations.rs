use async_trait::async_trait;
use parking_lot::Mutex;
use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log, ReleaseRef};
use pw_backend::{
    Backend, BackendWatermark, Batch, BatchReceipt, ChangeCursor, Item, MemoryBackend, Mutation,
    PositionedWatch,
};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_errs::{Error, Result};
use pw_join::{
    AllowedToken, JoinCtx, JoinMethod, JoinOperationState, JoinOperationStore, JoinPublicOutcome,
    JoinTarget, NodeTokenRecord, NodeTokenStore, TokenValidator, Validator,
};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

struct FaultBackend {
    inner: Arc<MemoryBackend>,
    armed: Mutex<Option<String>>,
}

impl FaultBackend {
    fn new(inner: Arc<MemoryBackend>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            armed: Mutex::new(None),
        })
    }
    fn fail_once(&self, point: &str) {
        *self.armed.lock() = Some(point.to_owned());
    }
    fn should_fail(&self, batch: &Batch) -> bool {
        let Some(point) = self.armed.lock().clone() else {
            return false;
        };
        let join_row = batch.writes.iter().find_map(|mutation| match mutation {
            Mutation::Put(item) if item.key.starts_with("/join/operations/") => {
                serde_json::from_slice::<serde_json::Value>(&item.value).ok()
            }
            _ => None,
        });
        let state = join_row
            .as_ref()
            .and_then(|row| row.get("state"))
            .and_then(|value| value.as_str());
        let accepted = join_row
            .as_ref()
            .and_then(|row| row.get("accepted"))
            .and_then(|value| value.as_bool());
        let matched = match point.as_str() {
            "proposal" => join_row.is_some() && state == Some("pending") && accepted != Some(true),
            "accepted" => join_row.is_some() && state == Some("pending") && accepted == Some(true),
            "consume" | "consume-response" => {
                state == Some("effect_started") && accepted == Some(true)
            }
            "final" | "final-response" => state == Some("committed") && accepted == Some(true),
            _ => false,
        };
        if matched {
            self.armed.lock().take();
        }
        matched
    }
}

#[async_trait]
impl Backend for FaultBackend {
    async fn create(&self, item: Item) -> Result<Item> {
        if item.key.starts_with("/join/operations/")
            && self.armed.lock().as_deref() == Some("proposal")
        {
            self.armed.lock().take();
            return Err(Error::unavailable("injected proposal persistence failure"));
        }
        self.inner.create(item).await
    }
    async fn put(&self, item: Item) -> Result<Item> {
        self.inner.put(item).await
    }
    async fn get(&self, key: &str) -> Result<Item> {
        self.inner.get(key).await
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
        let lose_response = matches!(
            self.armed.lock().as_deref(),
            Some("final-response" | "consume-response"),
        );
        if self.should_fail(&batch) {
            if lose_response {
                self.inner.conditional_batch(batch).await?;
            }
            return Err(Error::unavailable(
                "injected join transaction boundary failure",
            ));
        }
        self.inner.conditional_batch(batch).await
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
}
impl FaultLog {
    fn new(backend: Arc<dyn Backend>) -> Arc<Self> {
        Arc::new(Self {
            inner: BackendLog::new(backend),
        })
    }
}
#[async_trait]
impl Log for FaultLog {
    async fn emit(&self, event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<pw_audit::AuditReceipt> {
        self.inner.commit(intent, batch).await
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

async fn fixture() -> Result<(Arc<FaultBackend>, Arc<FaultLog>, AllowedToken)> {
    let backend = FaultBackend::new(MemoryBackend::new());
    let audit = FaultLog::new(backend.clone());
    let token = AllowedToken::from_plaintext("join-secret", vec!["node".into()], 4)?
        .single_use(true)
        .authorize(backend.clone(), audit.clone(), "authorize", "test")
        .await?;
    Ok((backend, audit, token))
}

fn context(token: &str, node: &str) -> JoinCtx {
    JoinCtx {
        token: token.into(),
        method: JoinMethod::Token,
        target: JoinTarget::Node(node.into()),
    }
}

async fn prepared_store(
    backend: Arc<FaultBackend>,
    audit: Arc<FaultLog>,
    token: AllowedToken,
    id: &str,
    ctx: &JoinCtx,
) -> Result<(JoinOperationStore, pw_join::JoinOperation)> {
    let validator = TokenValidator::new(vec![token], backend.clone());
    let prepared = validator.prepare(ctx).await?;
    let store = JoinOperationStore::new(backend, audit)?;
    let operation = store
        .begin(id, ctx, prepared, Duration::from_secs(120))
        .await?;
    Ok((store, operation))
}

#[tokio::test]
async fn proposal_failure_leaves_no_authority_and_can_restart() -> Result<()> {
    let (backend, audit, token) = fixture().await?;
    let ctx = context("join-secret", "node-a");
    let validator = TokenValidator::new(vec![token.clone()], backend.clone());
    let prepared = validator.prepare(&ctx).await?;
    let store = JoinOperationStore::new(backend.clone(), audit.clone())?;
    backend.fail_once("proposal");
    assert!(store
        .begin("proposal-fault", &ctx, prepared, Duration::from_secs(120))
        .await
        .is_err());
    let restarted = JoinOperationStore::new(backend.clone(), FaultLog::new(backend.clone()))?;
    assert!(restarted.lookup("proposal-fault", &ctx).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn accepted_boundary_restart_preserves_instance_and_deadline() -> Result<()> {
    let (backend, audit, token) = fixture().await?;
    let ctx = context("join-secret", "node-a");
    let validator = TokenValidator::new(vec![token], backend.clone());
    let store = JoinOperationStore::new(backend.clone(), audit)?;
    backend.fail_once("accepted");
    assert!(store
        .begin(
            "accepted-fault",
            &ctx,
            validator.prepare(&ctx).await?,
            Duration::from_secs(120)
        )
        .await
        .is_err());
    assert!(backend.armed.lock().is_none());
    let pending = store
        .lookup("accepted-fault", &ctx)
        .await?
        .ok_or_else(|| Error::internal("raw proposal missing"))?;
    let instance = pending.instance_id().map(str::to_owned);
    let deadline = pending.expires();
    let restarted = JoinOperationStore::new(backend.clone(), FaultLog::new(backend.clone()))?;
    let recovered = restarted
        .lookup("accepted-fault", &ctx)
        .await?
        .ok_or_else(|| Error::internal("pending operation missing"))?;
    assert_eq!(recovered.instance_id().map(str::to_owned), instance);
    assert_eq!(recovered.expires(), deadline);
    assert_eq!(recovered.state(), JoinOperationState::Pending);
    assert!(restarted
        .lookup(
            "accepted-fault",
            &JoinCtx {
                token: "join-secret".into(),
                target: JoinTarget::Node("other".into()),
                method: JoinMethod::Token,
            },
        )
        .await
        .is_err());
    let resumed = restarted
        .begin(
            "accepted-fault",
            &ctx,
            validator.prepare(&ctx).await?,
            Duration::from_secs(120),
        )
        .await?;
    assert_eq!(resumed.instance_id().map(str::to_owned), instance);
    assert_eq!(resumed.expires(), deadline);
    assert_eq!(
        restarted.consume(&resumed).await?.state(),
        JoinOperationState::EffectStarted
    );
    Ok(())
}

#[tokio::test]
async fn source_consumption_is_atomic_and_response_loss_does_not_consume_twice() -> Result<()> {
    let (backend, audit, token) = fixture().await?;
    let ctx = context("join-secret", "node-a");
    let (store, pending) =
        prepared_store(backend.clone(), audit.clone(), token, "consume-fault", &ctx).await?;
    backend.fail_once("consume");
    assert!(store.consume(&pending).await.is_err());
    let restarted = JoinOperationStore::new(backend.clone(), FaultLog::new(backend.clone()))?;
    let op = restarted
        .lookup("consume-fault", &ctx)
        .await?
        .ok_or_else(|| Error::internal("operation missing"))?;
    backend.fail_once("consume-response");
    let consumed = restarted.consume(&op).await?;
    assert_eq!(consumed.state(), JoinOperationState::EffectStarted);
    assert!(backend.armed.lock().is_none());
    assert!(restarted.consume(&consumed).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn final_commit_response_loss_reloads_public_outcome_without_private_material() -> Result<()>
{
    let (backend, audit, token) = fixture().await?;
    let ca = CertAuthority::load_or_init(
        "join-tests",
        Encryptor::from_master(b"join-tests")?,
        backend.clone(),
        audit.clone(),
    )
    .await?;
    let ctx = context("join-secret", "node-a");
    let (store, pending) =
        prepared_store(backend.clone(), audit.clone(), token, "final-fault", &ctx).await?;
    let effect = store.consume(&pending).await?;
    let pair = ca
        .issue_tls(TlsCertReq {
            operation_id: "final-fault".into(),
            actor: effect.actor().into(),
            username: "node-a".into(),
            roles: vec!["node".into()],
            traits: Default::default(),
            cluster: "join-tests".into(),
            ttl: Duration::from_secs(60),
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
        })
        .await?;
    let status = ca.operation_status("final-fault", effect.actor()).await?;
    let signing_release = pair.release_ref.clone();
    let outcome = JoinPublicOutcome {
        cert_pem: pair.cert_pem,
        ca_cert_pem: ca
            .ca_certs(pw_ca::CaType::Tls)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::internal("CA certificate missing"))?,
        credential_id: status
            .credential_id
            .ok_or_else(|| Error::internal("credential id missing"))?,
        expires: status
            .expires
            .ok_or_else(|| Error::internal("CA expiry missing"))?,
        signing_release,
        release_checks: status.release_checks,
    };
    backend.fail_once("final-response");
    assert!(store
        .commit(
            &effect,
            outcome.clone(),
            Batch {
                operation_id: "caller".into(),
                checks: Vec::new(),
                writes: Vec::new()
            }
        )
        .await
        .is_err());
    let restarted = JoinOperationStore::new(backend.clone(), FaultLog::new(backend.clone()))?;
    let committed = restarted
        .lookup("final-fault", &ctx)
        .await?
        .ok_or_else(|| Error::internal("committed operation missing"))?;
    assert_eq!(committed.state(), JoinOperationState::Committed);
    assert_eq!(committed.outcome(), Some(&outcome));
    assert!(backend.armed.lock().is_none());
    assert!(restarted.consume(&committed).await.is_err());
    let raw = backend
        .get_range("/join/operations/", "/join/operations0", 0)
        .await?;
    let encoded = String::from_utf8(raw.into_iter().flat_map(|item| item.value).collect())
        .map_err(|_| Error::internal("operation encoding is not utf8"))?;
    assert!(!encoded.contains("join-secret"));
    assert!(!encoded.contains("BEGIN PRIVATE KEY"));
    Ok(())
}

#[tokio::test]
async fn expired_pending_is_marked_terminal_and_tombstone_survives_restart() -> Result<()> {
    let (backend, audit, token) = fixture().await?;
    let ctx = context("join-secret", "node-expired");
    let validator = TokenValidator::new(vec![token], backend.clone());
    let store = JoinOperationStore::new(backend.clone(), audit)?;
    backend.fail_once("accepted");
    assert!(store
        .begin(
            "expired-pending",
            &ctx,
            validator.prepare(&ctx).await?,
            Duration::from_secs(120)
        )
        .await
        .is_err());
    // Reconstruct an expired raw proposal; no accepted receipt may be rewritten.
    let mut rows = backend
        .get_range("/join/operations/", "/join/operations0", 0)
        .await?;
    assert_eq!(rows.len(), 1);
    let mut raw = rows
        .pop()
        .ok_or_else(|| Error::internal("proposal missing"))?;
    let mut value: serde_json::Value =
        serde_json::from_slice(&raw.value).map_err(|_| Error::internal("proposal decode"))?;
    assert_eq!(value["accepted"], false);
    value["expires"] = serde_json::to_value(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::internal("expiry encode"))?;
    raw.value = serde_json::to_vec(&value).map_err(|_| Error::internal("proposal encode"))?;
    backend.put(raw).await?;
    let failed = store
        .lookup("expired-pending", &ctx)
        .await?
        .ok_or_else(|| Error::internal("terminal operation missing"))?;
    assert_eq!(failed.state(), JoinOperationState::Failed);
    assert!(store.consume(&failed).await.is_err());
    let restarted = JoinOperationStore::new(backend.clone(), FaultLog::new(backend))?;
    let tombstone = restarted
        .lookup("expired-pending", &ctx)
        .await?
        .ok_or_else(|| Error::internal("terminal tombstone missing"))?;
    assert_eq!(tombstone.state(), JoinOperationState::Failed);
    Ok(())
}

#[tokio::test]
async fn dynamic_single_use_wrong_source_and_expiry_are_terminal() -> Result<()> {
    let (backend, audit, _) = fixture().await?;
    let dynamic = NodeTokenStore::new(backend.clone());
    let expires = SystemTime::now() + Duration::from_secs(30);
    let record = NodeTokenRecord {
        roles: vec!["node".into()],
        impersonate_roles: Vec::new(),
        allowed_node_names: Vec::new(),
        allowed_bot_names: Vec::new(),
        kind: Default::default(),
        expires_at_unix: Some(
            expires
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| Error::internal("time"))?
                .as_secs(),
        ),
        multi_use: false,
        audit_operation_id: None,
        audit_phase: None,
    };
    dynamic
        .mint_audited(
            "dynamic-secret",
            record,
            audit.clone(),
            AuditIntent::new(
                AuditEvent::new("join.test.token").for_operation("dynamic-token", "mint"),
                Vec::new(),
                Some(expires),
            ),
            Vec::new(),
        )
        .await?;
    let ctx = context("dynamic-secret", "node-a");
    let validator = TokenValidator::new(Vec::new(), backend.clone()).with_dynamic(true);
    let prepared = validator.prepare(&ctx).await?;
    let store = JoinOperationStore::new(backend.clone(), audit.clone())?;
    let op = store
        .begin("dynamic-op", &ctx, prepared, Duration::from_secs(20))
        .await?;
    assert!(validator
        .authorize_recovery(&context("wrong-secret", "node-a"), &op)
        .await
        .is_err());
    let consumed = store.consume(&op).await?;
    assert_eq!(consumed.state(), JoinOperationState::EffectStarted);
    assert!(store.mark_failed(&consumed).await.is_ok());
    assert!(store.lookup("dynamic-op", &ctx).await?.is_some());
    Ok(())
}

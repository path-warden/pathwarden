use super::harness::Harness;
use super::*;
use pw_audit::BackendLog;
use pw_backend::MemoryBackend;
use pw_ca::{CaType, CertAuthority, Encryptor};
use pw_test_support::TestResult;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Weak;

async fn manager() -> TestResult<Harness> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"websession-test")?,
            backend.clone(),
            audit.clone(),
        )
        .await?,
    );
    Ok(Harness::new(backend, issuer, "test-cluster", audit).await?)
}

fn traits() -> Traits {
    let mut t = Traits::new();
    t.insert("email".into(), vec!["alice@example.com".into()]);
    t
}

struct FailAcceptLog {
    inner: Arc<dyn Log>,
    fail_commit: bool,
}

#[async_trait]
impl Log for FailAcceptLog {
    async fn emit(&self, event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<pw_backend::BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, _release: &ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        Err(Error::unavailable("audit sink unavailable"))
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<pw_audit::AuditReceipt> {
        if self.fail_commit {
            return Err(Error::unavailable("audit sink unavailable"));
        }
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
struct FailAfterOutcomeCommit {
    inner: Arc<dyn Log>,
    failed: AtomicBool,
}

#[async_trait]
impl Log for FailAfterOutcomeCommit {
    async fn emit(&self, event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<pw_backend::BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<pw_audit::AuditReceipt> {
        let receipt = self.inner.commit(intent.clone(), batch).await?;
        if intent.event.kind == events::SESSION_START && !self.failed.swap(true, Ordering::SeqCst) {
            return Err(Error::unavailable("lost outcome commit response"));
        }
        Ok(receipt)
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
pub(super) struct PhaseFaultLog {
    inner: Arc<dyn Log>,
    fail_phase: AtomicU8,
    fail_once: AtomicBool,
    lose_response: AtomicBool,
    rotate_before_outcome: Option<Weak<CertAuthority>>,
    rotated: AtomicBool,
}

impl PhaseFaultLog {
    pub(super) fn new(inner: Arc<dyn Log>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_phase: AtomicU8::new(0),
            fail_once: AtomicBool::new(false),
            lose_response: AtomicBool::new(false),
            rotate_before_outcome: None,
            rotated: AtomicBool::new(false),
        })
    }
    fn phase_code(phase: &str) -> u8 {
        match phase {
            "session.effect" => 1,
            "session.signing" => 2,
            "session.outcome" => 3,
            "session.signed" => 4,
            "device.tls.prepare" => 5,
            "device.tls.effect_claimed" => 6,
            "device.tls.outcome" => 7,
            _ => 0,
        }
    }
    pub(super) fn fail_once(&self, phase: &str) {
        self.fail_phase
            .store(Self::phase_code(phase), Ordering::SeqCst);
        self.lose_response.store(false, Ordering::SeqCst);
        self.fail_once.store(true, Ordering::SeqCst);
    }
    pub(super) fn lose_once(&self, phase: &str) {
        self.fail_phase
            .store(Self::phase_code(phase), Ordering::SeqCst);
        self.lose_response.store(true, Ordering::SeqCst);
        self.fail_once.store(true, Ordering::SeqCst);
    }
    fn with_rotation(mut self: Arc<Self>, ca: &Arc<CertAuthority>) -> Result<Arc<Self>> {
        Arc::get_mut(&mut self)
            .ok_or_else(|| Error::internal("rotation fixture already shared"))?
            .rotate_before_outcome = Some(Arc::downgrade(ca));
        Ok(self)
    }
}

#[async_trait]
impl Log for PhaseFaultLog {
    async fn emit(&self, event: AuditEvent) -> Result<pw_audit::AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<pw_backend::BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<pw_audit::AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<pw_audit::AuditReceipt> {
        let phase = intent.event.phase.as_str();
        let code = Self::phase_code(phase);
        let injected = code != 0
            && self.fail_phase.load(Ordering::SeqCst) == code
            && self.fail_once.swap(false, Ordering::SeqCst);
        if injected && !self.lose_response.load(Ordering::SeqCst) {
            return Err(Error::unavailable("injected phase failure"));
        }
        if phase == "session.outcome" && !self.rotated.swap(true, Ordering::SeqCst) {
            if let Some(ca) = self.rotate_before_outcome.as_ref().and_then(Weak::upgrade) {
                ca.rotate(CaType::Jwt, "outcome-interleaving", "test", Vec::new())
                    .await?;
            }
        }
        let receipt = self.inner.commit(intent, batch).await?;
        if injected {
            return Err(Error::unavailable("lost phase commit response"));
        }
        Ok(receipt)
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

async fn fault_manager() -> TestResult<(Harness, Arc<PhaseFaultLog>)> {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"websession-faults")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );
    let fault = PhaseFaultLog::new(base);
    Ok((
        Harness::new(backend, issuer, "test-cluster", fault.clone()).await?,
        fault,
    ))
}

#[tokio::test]
async fn issue_then_validate_returns_session() -> TestResult {
    let m = manager().await?;
    let (token, session) = m
        .fixture_issue(
            "issue-1",
            "alice",
            vec!["viewer".into()],
            traits(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let res = m.validate(&token).await?;
    assert_eq!(res.session.id, session.id);
    assert_eq!(res.session.context.identity.username, "alice");
    assert!(res.renewed_token.is_none());
    Ok(())
}

#[tokio::test]
async fn revoked_session_fails_validation_even_with_valid_jwt() -> TestResult {
    let m = manager().await?;
    let (token, session) = m
        .fixture_issue(
            "revoke-1",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    m.fixture_revoke(&session.id).await?;
    assert!(matches!(
        m.validate(&token).await,
        Err(Error::Unauthenticated(_))
    ));
    Ok(())
}

#[tokio::test]
async fn revoke_all_clears_user_sessions() -> TestResult {
    let m = manager().await?;
    let (_t1, _) = m
        .fixture_issue(
            "all-1",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (_t2, _) = m
        .fixture_issue(
            "all-2",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (bob, _) = m
        .fixture_issue(
            "all-3",
            "bob",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    m.fixture_revoke_all("alice").await?;
    assert!(m.validate(&bob).await.is_ok());
    Ok(())
}

#[test]
fn needs_renewal_threshold() {
    let issued = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let context = AcceptedContextFacts {
        identity: Identity {
            username: "a".into(),
            roles: vec!["viewer".into()],
            traits: Traits::new(),
            mfa_verified: false,
        },
        connector_id: "fixture".into(),
        connector_revision: None,
        authentication_methods: vec!["password".into()],
        oidc_subject_binding: None,
        saml_subject_binding: None,
        saml_logout: None,
        source_binding: "fixture".into(),
        source_ip: None,
        expires_at: issued + Duration::from_secs(400),
        flow_id: "test".into(),
        grant_id: None,
    };
    let session = Session {
        id: "x".into(),
        source_context: context.clone(),
        context,
        issued_at: issued,
        renewed_at: None,
        generation: REMEDIATION_GENERATION,
        authority_checks: vec![],
        release_ref: ReleaseRef {
            operation_id: "test".into(),
            phase: "session.outcome".into(),
        },
    };
    assert!(!session.needs_renewal(issued + Duration::from_secs(299)));
    assert!(session.needs_renewal(issued + Duration::from_secs(301)));
}

#[tokio::test]
async fn validate_auto_renews_near_expiry() -> TestResult {
    let m = manager().await?;
    let operation_id = "auto-renew";
    let now = SystemTime::now();
    let policy = m.backend.get("/resilience_policy/alice").await?;
    let caller = m
        .complete_login(
            operation_id,
            CompletedLogin {
                identity: Identity {
                    username: "alice".into(),
                    roles: vec!["viewer".into()],
                    traits: Traits::new(),
                    mfa_verified: false,
                },
                connector_id: "resilience".into(),
                connector_revision: None,
                authentication_methods: vec!["password".into()],
                oidc_subject_binding: None,
                saml_subject_binding: None,
                saml_logout: None,
                source_binding: "resilience:alice".into(),
                source_ip: None,
                credential_expires_at: now + Duration::from_secs(3600),
                flow_id: operation_id.into(),
                checks: vec![Condition::Revision {
                    key: policy.key,
                    revision: policy.revision,
                }],
                login_token_id: None,
            },
        )
        .await?;
    let grant_id = caller
        .grant_id()
        .ok_or_else(|| Error::internal("missing fixture grant"))?;
    let grant = grants::read_grant(&m.backend, &m.audit, grant_id, caller.source_binding()).await?;
    let request = SessionRequest::Issue {
        grant_id,
        source_binding: caller.source_binding(),
    };
    let (generation, generation_check) = m.generation().await?;
    let mut authority_checks = m.decision(&caller).await?.checks.conditions().to_vec();
    authority_checks.extend([generation_check, m.subject_guard("alice").await?]);
    let mut checks = grant.record.source_checks;
    checks.push(grant.check);
    checks.extend(authority_checks.clone());
    let mut source = grant.record.context;
    source.grant_id = None;
    let mut effective = source.clone();
    effective.expires_at = now + Duration::from_secs(10);
    let preparation = Preparation {
        fingerprint: m.fingerprint(operation_id, &request)?,
        mode: "issue".into(),
        session: Session {
            id: Manager::stable_id(operation_id, "session"),
            context: effective,
            source_context: source,
            issued_at: now - Duration::from_secs(90),
            renewed_at: None,
            generation,
            authority_checks,
            release_ref: ReleaseRef {
                operation_id: operation_id.into(),
                phase: "session.outcome".into(),
            },
        },
        source_revision: None,
        grant_id: Some(grant_id.into()),
        login_token_id: None,
        checks,
        state: PreparationState::Pending,
        release_ref: ReleaseRef {
            operation_id: operation_id.into(),
            phase: "session.prepare".into(),
        },
    };
    let revision = m.commit_preparation(None, &preparation).await?;
    let (token, original) = m.resume(preparation, revision, Vec::new()).await?;
    let res = m.validate(&token).await?;
    assert!(res.renewed_token.is_some());
    assert!(res.session.context.expires_at > original.context.expires_at);
    Ok(())
}

#[tokio::test]
async fn tampered_token_is_rejected() -> TestResult {
    let m = manager().await?;
    let (token, _) = m
        .fixture_issue(
            "tamper-1",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let mut bad = token;
    bad.push('x');
    assert!(matches!(
        m.validate(&bad).await,
        Err(Error::Unauthenticated(_))
    ));
    Ok(())
}

#[tokio::test]
async fn token_from_other_issuer_is_rejected() -> TestResult {
    let m1 = manager().await?;
    let m2 = manager().await?;
    let (token, _) = m1
        .fixture_issue(
            "issuer-1",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert!(m2.validate(&token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn repeated_issue_binds_all_input_and_reuses_prepared_token() -> TestResult {
    let m = manager().await?;
    let (first, session) = m
        .fixture_issue(
            "stable-1",
            "alice",
            vec!["viewer".into()],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (second, again) = m
        .fixture_issue(
            "stable-1",
            "alice",
            vec!["viewer".into()],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert_eq!(first, second);
    assert_eq!(session, again);
    assert!(m
        .fixture_issue(
            "stable-1",
            "bob",
            vec!["viewer".into()],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    Ok(())
}
#[tokio::test]
async fn revoke_accept_failure_keeps_session_denied() -> TestResult {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"revoke-failure")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );
    let audit: Arc<dyn Log> = Arc::new(FailAcceptLog {
        inner: base,
        fail_commit: false,
    });
    let m = Harness::new(backend, issuer, "test-cluster", audit).await?;
    let (token, session) = m
        .fixture_issue(
            "revoke-failure",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert!(m.fixture_revoke(&session.id).await.is_err());
    assert!(matches!(
        m.validate(&token).await,
        Err(Error::Unauthenticated(_))
    ));
    Ok(())
}

#[tokio::test]
async fn issue_commit_failure_does_not_leave_usable_session() -> TestResult {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"commit-failure")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );
    let audit: Arc<dyn Log> = Arc::new(FailAcceptLog {
        inner: base,
        fail_commit: true,
    });
    let m = Harness::new(backend, issuer, "test-cluster", audit).await?;
    assert!(m
        .fixture_issue(
            "commit-failure",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    assert!(m
        .backend
        .get_range("/web_sessions/", "/web_sessions0", 0)
        .await?
        .is_empty());
    Ok(())
}

#[tokio::test]
async fn explicit_renewal_retries_without_resigning() -> TestResult {
    let m = manager().await?;
    let (_, session) = m
        .fixture_issue(
            "stable-renew-base",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (first, renewed) = m.fixture_renew("stable-renew", &session.id).await?;
    let (second, again) = m.fixture_renew("stable-renew", &session.id).await?;
    assert_eq!(first, second);
    assert_eq!(renewed, again);
    Ok(())
}

#[tokio::test]
async fn raw_or_old_reference_revision_is_denied() -> TestResult {
    let m = manager().await?;
    let (_token, session) = m
        .fixture_issue(
            "revision-ref",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let item = m.backend.get(&session_key(&session.id)).await?;
    m.backend
        .put(Item::new(item.key, item.value).with_expiry(session.context.expires_at))
        .await?;
    assert!(m.fixture_get_by_id(&session.id).await.is_err());
    Ok(())
}

#[tokio::test]
async fn revoked_retry_does_not_resurrect_session() -> TestResult {
    let m = manager().await?;
    let (token, session) = m
        .fixture_issue(
            "revoke-retry",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    m.fixture_revoke(&session.id).await?;
    assert!(m
        .fixture_issue(
            "revoke-retry",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    assert!(m.validate(&token).await.is_err());
    assert!(m.backend.get(&session_key(&session.id)).await.is_err());
    Ok(())
}

#[tokio::test]
async fn concurrent_same_operation_has_one_durable_session() -> TestResult {
    let m = Arc::new(manager().await?);
    let left = m.clone();
    let right = m.clone();
    let (a, b) = tokio::join!(
        left.fixture_issue(
            "concurrent-session",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        ),
        right.fixture_issue(
            "concurrent-session",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        ),
    );
    assert!(a.is_ok() || b.is_ok());
    assert_eq!(
        m.backend
            .get_range("/web_sessions/", "/web_sessions0", 0)
            .await?
            .len(),
        1
    );
    let signed = m.audit.search(Some("jwt.signed".into()), 10).await?;
    assert_eq!(signed.len(), 1);
    Ok(())
}
#[tokio::test]
async fn committed_lost_outcome_retries_without_resigning() -> TestResult {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"lost-outcome")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );
    let audit: Arc<dyn Log> = Arc::new(FailAfterOutcomeCommit {
        inner: base,
        failed: AtomicBool::new(false),
    });
    let m = Harness::new(backend, issuer, "test-cluster", audit).await?;
    assert!(m
        .fixture_issue(
            "lost-outcome",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    let (token, _) = m
        .fixture_issue(
            "lost-outcome",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert!(m.validate(&token).await.is_ok());
    let signed = m.audit.search(Some("jwt.signed".into()), 20).await?;
    assert_eq!(
        signed
            .iter()
            .filter(|event| event.operation_id == "lost-outcome:jwt")
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn changed_full_input_conflicts_with_prepared_operation() -> TestResult {
    let m = manager().await?;
    let (_, _) = m
        .fixture_issue(
            "full-input-conflict",
            "alice",
            vec!["viewer".into()],
            Traits::new(),
            Duration::from_secs(300),
            "oidc",
        )
        .await?;
    assert!(m
        .fixture_issue(
            "full-input-conflict",
            "alice",
            vec!["admin".into()],
            Traits::new(),
            Duration::from_secs(301),
            "saml"
        )
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn outcome_failure_recovers_issue_and_renew_without_resigning() -> TestResult {
    let (m, fault) = fault_manager().await?;
    fault.fail_once("session.outcome");
    assert!(m
        .fixture_issue(
            "outcome-issue",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    let (prepared, _) = m
        .load_preparation("outcome-issue")
        .await?
        .ok_or_else(|| Error::internal("missing signed preparation"))?;
    assert!(m.fixture_get_by_id(&prepared.session.id).await.is_err());
    let expected = prepared.session.clone();
    let (token, actual) = m
        .fixture_issue(
            "outcome-issue",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert_eq!(actual, expected);
    assert!(m.validate(&token).await.is_ok());
    let signed = m.audit.search(Some("jwt.signed".into()), 100).await?;
    assert_eq!(
        signed
            .iter()
            .filter(|event| event.operation_id == "outcome-issue:jwt")
            .count(),
        1
    );

    let (_, source) = m
        .fixture_issue(
            "outcome-renew-source",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    fault.fail_once("session.outcome");
    assert!(m.fixture_renew("outcome-renew", &source.id).await.is_err());
    let (prepared, _) = m
        .load_preparation("outcome-renew")
        .await?
        .ok_or_else(|| Error::internal("missing signed renewal"))?;
    assert!(m.fixture_get_by_id(&prepared.session.id).await.is_err());
    let expected = prepared.session.clone();
    let (token, actual) = m.fixture_renew("outcome-renew", &source.id).await?;
    assert_eq!(actual, expected);
    assert!(m.validate(&token).await.is_ok());
    let signed = m.audit.search(Some("jwt.signed".into()), 100).await?;
    assert_eq!(
        signed
            .iter()
            .filter(|event| event.operation_id == "outcome-renew:jwt")
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn rewritten_provisional_session_cannot_be_published() -> TestResult {
    for renew in [false, true] {
        let (m, fault) = fault_manager().await?;
        let source = if renew {
            Some(
                m.fixture_issue(
                    "rewrite-source",
                    "alice",
                    vec![],
                    Traits::new(),
                    Duration::from_secs(3600),
                    "",
                )
                .await?
                .1,
            )
        } else {
            None
        };
        let operation = if renew {
            "rewrite-renew"
        } else {
            "rewrite-issue"
        };
        let id = source.as_ref().map_or_else(
            || Manager::stable_id(operation, "session"),
            |s| s.id.clone(),
        );
        fault.fail_once("session.outcome");
        let first = if renew {
            m.fixture_renew(operation, &id).await
        } else {
            m.fixture_issue(
                operation,
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await
        };
        assert!(first.is_err());
        let item = m.backend.get(&session_key(&id)).await?;
        m.backend
            .put(
                Item::new(item.key, item.value)
                    .with_expiry(SystemTime::now() + Duration::from_secs(3600)),
            )
            .await?;
        let rewritten_revision = m.backend.get(&session_key(&id)).await?.revision;
        assert!(if renew {
            m.fixture_renew(operation, &id).await.is_err()
        } else {
            m.fixture_issue(
                operation,
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                "",
            )
            .await
            .is_err()
        });
        assert!(m.fixture_get_by_id(&id).await.is_err());
        assert_eq!(
            m.backend.get(&session_key(&id)).await?.revision,
            rewritten_revision
        );
        assert!(m
            .audit
            .check_release(&ReleaseRef {
                operation_id: operation.into(),
                phase: "session.outcome".into(),
            })
            .await
            .is_err());
        let signed = m.audit.search(Some("jwt.signed".into()), 100).await?;
        assert_eq!(
            signed
                .iter()
                .filter(|event| event.operation_id == format!("{operation}:jwt"))
                .count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn rewritten_preparation_receipt_blocks_every_resume_phase() -> TestResult {
    for phase in ["session.effect", "session.signed", "session.outcome"] {
        let (m, fault) = fault_manager().await?;
        fault.fail_once(phase);
        assert!(m
            .fixture_issue(
                phase,
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                ""
            )
            .await
            .is_err());
        let item = m.backend.get(&Manager::prep_key(phase)).await?;
        m.backend
            .put(
                Item::new(item.key, item.value)
                    .with_expiry(SystemTime::now() + Duration::from_secs(3600)),
            )
            .await?;
        assert!(m
            .fixture_issue(
                phase,
                "alice",
                vec![],
                Traits::new(),
                Duration::from_secs(3600),
                ""
            )
            .await
            .is_err());
        assert!(m
            .fixture_get_by_id(&Manager::stable_id(phase, "session"))
            .await
            .is_err());
        let signed = m.audit.search(Some("jwt.signed".into()), 100).await?;
        assert_eq!(
            signed
                .iter()
                .filter(|event| event.operation_id == format!("{phase}:jwt"))
                .count(),
            if phase == "session.effect" { 0 } else { 1 }
        );
    }
    Ok(())
}
#[tokio::test]
async fn revoke_all_failure_revokes_all_matching_sessions() -> TestResult {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"revoke-all-failure")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );
    let audit: Arc<dyn Log> = Arc::new(FailAcceptLog {
        inner: base,
        fail_commit: false,
    });
    let m = Harness::new(backend, issuer, "test-cluster", audit).await?;
    let (alice_one, first) = m
        .fixture_issue(
            "revoke-match-1",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (alice_two, second) = m
        .fixture_issue(
            "revoke-match-2",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    let (bob, unrelated) = m
        .fixture_issue(
            "revoke-unrelated",
            "bob",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert!(m.fixture_revoke_all("alice").await.is_err());
    assert!(m.validate(&alice_one).await.is_err());
    assert!(m.validate(&alice_two).await.is_err());
    assert!(m.fixture_get_by_id(&first.id).await.is_err());
    assert!(m.fixture_get_by_id(&second.id).await.is_err());
    assert!(m.validate(&bob).await.is_ok());
    assert!(m.fixture_get_by_id(&unrelated.id).await.is_ok());
    Ok(())
}
#[tokio::test]

async fn rotation_before_publication_keeps_signer_authority_fenced() -> TestResult {
    let backend = MemoryBackend::new();
    let base: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let ca = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"rotation-fence")?,
            backend.clone(),
            base.clone(),
        )
        .await?,
    );

    let fault = PhaseFaultLog::new(base).with_rotation(&ca)?;
    let issuer: Arc<dyn Issuer> = ca.clone();
    let m = Harness::new(backend, issuer, "test-cluster", fault).await?;
    assert!(m
        .fixture_issue(
            "rotation-fence",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            ""
        )
        .await
        .is_err());
    assert!(m
        .fixture_get_by_id(&Manager::stable_id("rotation-fence", "session"))
        .await
        .is_err());
    let (token, session) = m
        .fixture_issue(
            "rotation-fence-fresh",
            "alice",
            vec![],
            Traits::new(),
            Duration::from_secs(3600),
            "",
        )
        .await?;
    assert!(m.validate(&token).await.is_ok());
    assert!(m.fixture_get_by_id(&session.id).await.is_ok());
    Ok(())
}
#[tokio::test]
async fn device_tls_before_commit_faults_retry_only_safe_phases() -> TestResult {
    for phase in [
        "device.tls.prepare",
        "device.tls.effect_claimed",
        "device.tls.outcome",
        "session.outcome",
    ] {
        let (m, fault) = fault_manager().await?;
        let operation = format!("device-before-{phase}");
        let pending = m.device_logins.create().await?;
        let context = m
            .fixture_complete_device(&operation, "alice", &pending)
            .await?;
        fault.fail_once(phase);
        assert!(
            m.issue(&operation, &context).await.is_err(),
            "{phase} must reject publication"
        );
        let issuance = format!("{operation}:cli-tls");
        let accepted_certificate = if matches!(phase, "device.tls.outcome" | "session.outcome") {
            let status = m.fixture_tls_status(&issuance, "alice").await?;
            assert_eq!(status.state, pw_ca::CaOperationState::Committed);
            assert!(status
                .public_certificate
                .as_ref()
                .is_some_and(|cert| !cert.is_empty()));
            status.public_certificate
        } else {
            assert!(m.fixture_tls_status(&issuance, "alice").await.is_err());
            None
        };
        let pending_token = m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?;
        assert_eq!(pending_token.status, "pending");
        assert!(pending_token.key_pem.is_none() && pending_token.cert_pem.is_none());
        if phase == "device.tls.outcome" {
            // The CA signed, but no accepted device journal retained the private key.
            // Retrying must not generate another key or pretend delivery is recoverable.
            assert!(m.issue(&operation, &context).await.is_err());
            assert_eq!(
                m.fixture_tls_status(&issuance, "alice")
                    .await?
                    .public_certificate,
                accepted_certificate
            );
            assert_eq!(
                m.device_logins
                    .poll(&pending.token_id, &pending.poll_secret)
                    .await?
                    .status,
                "pending"
            );
            continue;
        }
        let (_, session) = m.issue(&operation, &context).await?;
        assert_eq!(session.context.identity.username, "alice");
        let delivered = m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?;
        assert_eq!(delivered.status, "fulfilled");
        assert!(delivered
            .key_pem
            .as_ref()
            .is_some_and(|key| !key.is_empty()));
        if let Some(certificate) = accepted_certificate {
            assert_eq!(delivered.cert_pem.as_ref(), Some(&certificate));
        }
        assert!(m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await
            .is_err());
    }
    Ok(())
}

#[tokio::test]
async fn device_tls_lost_commit_response_never_replays_ambiguous_claim() -> TestResult {
    for phase in [
        "device.tls.prepare",
        "device.tls.effect_claimed",
        "device.tls.outcome",
        "session.outcome",
    ] {
        let (m, fault) = fault_manager().await?;
        let operation = format!("device-lost-{phase}");
        let pending = m.device_logins.create().await?;
        let context = m
            .fixture_complete_device(&operation, "alice", &pending)
            .await?;
        fault.lose_once(phase);
        let first = m.issue(&operation, &context).await;
        let issuance = format!("{operation}:cli-tls");
        if phase == "device.tls.effect_claimed" {
            assert!(matches!(first, Err(Error::Indeterminate(_))));
            assert!(m.fixture_tls_status(&issuance, "alice").await.is_err());
            assert!(m.issue(&operation, &context).await.is_err());
            assert!(m.fixture_tls_status(&issuance, "alice").await.is_err());
            let still_pending = m
                .device_logins
                .poll(&pending.token_id, &pending.poll_secret)
                .await?;
            assert_eq!(still_pending.status, "pending");
            assert!(still_pending.key_pem.is_none() && still_pending.cert_pem.is_none());
            continue;
        }
        let (token, session) = if phase == "session.outcome" {
            // The final publication can commit before its response is lost. A retry
            // reconciles the accepted outcome without repeating device issuance.
            assert!(matches!(first, Err(Error::Unavailable(_))));
            m.issue(&operation, &context).await?
        } else {
            // Device preparation and material publication reconcile accepted records
            // inside the original invocation.
            first?
        };
        let (retried_token, retried_session) = m.issue(&operation, &context).await?;
        assert_eq!(retried_token, token);
        assert_eq!(retried_session.id, session.id);
        let status = m.fixture_tls_status(&issuance, "alice").await?;
        assert_eq!(status.state, pw_ca::CaOperationState::Committed);
        let delivered = m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?;
        assert_eq!(delivered.status, "fulfilled");
        assert!(delivered
            .key_pem
            .as_ref()
            .is_some_and(|key| !key.is_empty()));
        assert_eq!(delivered.cert_pem, status.public_certificate);
        assert!(m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await
            .is_err());
    }
    Ok(())
}

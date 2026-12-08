use super::*;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, BackendLog, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt, Condition, Item, MemoryBackend};
use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime};

const RP: &str = "cluster.example.com";

struct ControlledAudit {
    inner: Arc<dyn Log>,
    fault: AtomicU8,
    rendezvous: Option<Arc<tokio::sync::Barrier>>,
}

#[async_trait::async_trait]
impl Log for ControlledAudit {
    async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt> {
        if let Some(barrier) = &self.rendezvous {
            barrier.wait().await;
        }
        let fault = self.fault.swap(0, Ordering::SeqCst);
        if fault == 1 {
            return Err(Error::unavailable("injected before durable commit"));
        }
        let result = self.inner.commit(intent, batch).await?;
        if fault == 2 {
            return Err(Error::unavailable("injected lost commit response"));
        }
        Ok(result)
    }
    async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

fn controlled(backend: Arc<dyn Backend>, fault: u8, race: bool) -> Arc<ControlledAudit> {
    Arc::new(ControlledAudit {
        inner: Arc::new(BackendLog::new(backend)),
        fault: AtomicU8::new(fault),
        rendezvous: race.then(|| Arc::new(tokio::sync::Barrier::new(2))),
    })
}

fn ceremony(id: &str) -> Ceremony {
    Ceremony {
        operation_id: id.into(),
        request_binding: "verified-source-fingerprint:step-up:30-seconds".into(),
        expires_at: SystemTime::now() + Duration::from_secs(30),
        checks: Vec::new(),
    }
}

async fn replica_race(same_challenge: bool, count: u32) -> TestResult {
    let backend = MemoryBackend::new();
    let audit = controlled(backend.clone(), 0, true);
    let first = BackendManager::new(
        backend.clone(),
        RP,
        audit.clone(),
        UserVerification::Required,
    );
    let second = BackendManager::new(backend, RP, audit, UserVerification::Required);
    let device = signer()?;
    first.store_credential("alice", cred(&device, 0)?).await?;
    let left = first.new_challenge("alice").await?;
    let right = if same_challenge {
        left.clone()
    } else {
        second.new_challenge("alice").await?
    };
    let a = make_assertion(&device, RP, &left.challenge, &expected_origin(RP), count)?;
    let b = if same_challenge {
        a.clone()
    } else {
        make_assertion(&device, RP, &right.challenge, &expected_origin(RP), count)?
    };
    let results = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            first.verify_and_consume("alice", &left.id, a, ceremony("replica-a")),
            second.verify_and_consume("alice", &right.id, b, ceremony("replica-b"))
        )
    })
    .await?;
    assert_eq!(
        usize::from(results.0.is_ok()) + usize::from(results.1.is_ok()),
        1,
        "one durable ceremony must win"
    );
    let credentials = first.list_credentials("alice").await?;
    assert_eq!(
        credentials[0].sign_count, count,
        "winner advances the durable counter"
    );
    Ok(())
}

#[tokio::test]
async fn replicas_cannot_consume_one_assertion_twice() -> TestResult {
    replica_race(true, 1).await
}

#[tokio::test]
async fn counterless_authenticators_still_have_single_use_challenges() -> TestResult {
    replica_race(true, 0).await
}

#[tokio::test]
async fn independent_challenges_cannot_commit_the_same_counter_transition() -> TestResult {
    replica_race(false, 1).await
}

#[tokio::test]
async fn precommit_failure_preserves_challenge_and_counter() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = controlled(backend.clone(), 1, false);
    let manager = BackendManager::new(backend, RP, audit, UserVerification::Required);
    let device = signer()?;
    manager.store_credential("alice", cred(&device, 0)?).await?;
    let challenge = manager.new_challenge("alice").await?;
    let response = make_assertion(&device, RP, &challenge.challenge, &expected_origin(RP), 1)?;
    let operation = ceremony("before-commit");
    assert!(matches!(
        manager
            .verify_and_consume("alice", &challenge.id, response.clone(), operation.clone())
            .await,
        Err(Error::Unavailable(_))
    ));
    assert_eq!(manager.list_credentials("alice").await?[0].sign_count, 0);
    manager
        .verify_and_consume("alice", &challenge.id, response, operation)
        .await?;
    assert_eq!(manager.list_credentials("alice").await?[0].sign_count, 1);
    Ok(())
}

#[tokio::test]
async fn lost_commit_response_recovers_original_bound_and_checks_current_authority() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = controlled(backend.clone(), 2, false);
    let manager = BackendManager::new(
        backend.clone(),
        RP,
        audit.clone(),
        UserVerification::Required,
    );
    let device = signer()?;
    manager.store_credential("alice", cred(&device, 0)?).await?;
    let authority = backend
        .put(Item::new("/test/authority", b"active".to_vec()))
        .await?;
    let challenge = manager.new_challenge("alice").await?;
    let response = make_assertion(&device, RP, &challenge.challenge, &expected_origin(RP), 1)?;
    let mut operation = ceremony("after-commit");
    operation.checks.push(Condition::Revision {
        key: authority.key.clone(),
        revision: authority.revision,
    });
    let expires = operation.expires_at;
    assert!(matches!(
        manager
            .verify_and_consume("alice", &challenge.id, response.clone(), operation.clone())
            .await,
        Err(Error::Unavailable(_))
    ));
    operation.expires_at += Duration::from_secs(10);
    let receipt = manager
        .verify_and_consume("alice", &challenge.id, response.clone(), operation.clone())
        .await?;
    assert_eq!(
        receipt.expires_at, expires,
        "retry cannot extend committed validity"
    );
    assert_eq!(manager.list_credentials("alice").await?[0].sign_count, 1);
    let updated = backend
        .put(Item::new(authority.key, b"revoked".to_vec()))
        .await?;
    assert!(
        manager
            .verify_and_consume("alice", &challenge.id, response.clone(), operation.clone())
            .await
            .is_err(),
        "recovery must not ignore authority revisions"
    );
    operation.checks = vec![Condition::Revision {
        key: updated.key,
        revision: updated.revision,
    }];
    let mut changed = response.clone();
    changed.signature[0] ^= 1;
    assert!(manager
        .verify_and_consume("alice", &challenge.id, changed, operation.clone())
        .await
        .is_err());
    operation.request_binding.push_str(":different-request");
    assert!(manager
        .verify_and_consume("alice", &challenge.id, response, operation)
        .await
        .is_err());
    let events = audit
        .search(Some("webauthn.ceremony.accepted".into()), 10)
        .await?;
    assert_eq!(
        events.len(),
        1,
        "one accepted security outcome despite response loss"
    );
    assert!(
        !events[0]
            .fields
            .keys()
            .any(|key| key.starts_with("assertion_")),
        "audit must not retain signed assertion material"
    );
    Ok(())
}

#[tokio::test]
async fn assertion_window_does_not_truncate_the_bounded_mfa_result() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = controlled(backend.clone(), 0, false);
    let manager = BackendManager::new(backend, RP, audit, UserVerification::Required);
    let device = signer()?;
    manager.store_credential("alice", cred(&device, 0)?).await?;
    let challenge = manager.new_challenge("alice").await?;
    let response = make_assertion(&device, RP, &challenge.challenge, &expected_origin(RP), 1)?;
    let mut operation = ceremony("bounded-result");
    operation.expires_at += Duration::from_secs(600);
    let expires = operation.expires_at;
    let receipt = manager
        .verify_and_consume("alice", &challenge.id, response, operation)
        .await?;
    assert_eq!(receipt.expires_at, expires);
    assert!(receipt.expires_at > challenge.expires_at);
    Ok(())
}

#[tokio::test]
async fn captured_and_current_uv_requirements_cannot_be_weakened() -> TestResult {
    for (captured, current) in [
        (UserVerification::Required, UserVerification::Discouraged),
        (UserVerification::Discouraged, UserVerification::Required),
    ] {
        let backend = MemoryBackend::new();
        let audit = controlled(backend.clone(), 0, false);
        let creator = BackendManager::new(backend.clone(), RP, audit.clone(), captured);
        let verifier = BackendManager::new(backend, RP, audit, current);
        let device = signer()?;
        creator.store_credential("alice", cred(&device, 0)?).await?;
        let challenge = creator.new_challenge("alice").await?;
        let no_uv = make_assertion_with_flags(
            &device,
            RP,
            &challenge.challenge,
            &expected_origin(RP),
            1,
            0x01,
        )?;
        assert!(matches!(
            verifier
                .verify_and_consume("alice", &challenge.id, no_uv, ceremony("policy-change"))
                .await,
            Err(Error::AccessDenied(_))
        ));
        let verified = make_assertion(&device, RP, &challenge.challenge, &expected_origin(RP), 1)?;
        verifier
            .verify_and_consume("alice", &challenge.id, verified, ceremony("policy-change"))
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn expired_result_cannot_resurrect_a_consumed_challenge() -> TestResult {
    let backend = MemoryBackend::new();
    let audit = controlled(backend.clone(), 0, false);
    let manager = BackendManager::new(backend, RP, audit, UserVerification::Required);
    let device = signer()?;
    manager.store_credential("alice", cred(&device, 0)?).await?;
    let challenge = manager.new_challenge("alice").await?;
    let response = make_assertion(&device, RP, &challenge.challenge, &expected_origin(RP), 1)?;
    let mut operation = ceremony("expired-result");
    operation.expires_at = SystemTime::now() + Duration::from_secs(2);
    let receipt = manager
        .verify_and_consume("alice", &challenge.id, response.clone(), operation.clone())
        .await?;
    tokio::time::sleep(
        receipt
            .expires_at
            .duration_since(SystemTime::now())
            .unwrap_or_default()
            + Duration::from_millis(5),
    )
    .await;
    operation.expires_at = SystemTime::now() + Duration::from_secs(30);
    assert!(matches!(
        manager
            .verify_and_consume("alice", &challenge.id, response, operation)
            .await,
        Err(Error::AccessDenied(_))
    ));
    assert_eq!(manager.list_credentials("alice").await?[0].sign_count, 1);
    let fresh = manager.new_challenge("alice").await?;
    let response = make_assertion(&device, RP, &fresh.challenge, &expected_origin(RP), 2)?;
    manager
        .verify_and_consume("alice", &fresh.id, response, ceremony("fresh-proof"))
        .await?;
    assert_eq!(manager.list_credentials("alice").await?[0].sign_count, 2);
    Ok(())
}

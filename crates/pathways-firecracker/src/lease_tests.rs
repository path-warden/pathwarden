use super::*;
use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::{Backend, MemoryBackend};
use pw_ca::{CertAuthority, Encryptor, Issuer, TlsCertReq};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_session::guard::SessionRuntime;
use pw_test_support::TestResult;
use std::time::Duration;
use tokio::time::timeout;

struct Fixture {
    runtime: SessionRuntime,
    lease: RuntimeLease,
    locking: JoinHandle<Result<pw_audit::AuditReceipt>>,
    release: oneshot::Sender<()>,
    reaped: oneshot::Receiver<()>,
    pid: u32,
}

impl Fixture {
    async fn revoking() -> TestResult<Self> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let ca = CertAuthority::load_or_init(
            "test", Encryptor::from_master(b"lease-test")?, backend.clone(), audit.clone(),
        ).await?;
        let pair = ca.issue_tls(TlsCertReq {
            operation_id: "lease-owner".into(), actor: "test".into(),
            username: "alice".into(), roles: vec![], traits: Default::default(),
            cluster: "test".into(), ttl: Duration::from_secs(120), expires: None,
            renewable: false, bot_name: None, pinned_ip: None, route_to_app: None,
            route_to_database: None, route_to_cluster: None, bot_instance: None,
            host_binding: None, generation: None, mfa_verified: false, checks: vec![],
        }).await?;
        let transport = pw_test_support::certificate_transport(&ca, &pair).await?;
        let context = transport.auth_context().ok_or("missing authenticated owner")?.clone();
        let first = BackendLockStore::new(backend.clone()).await?;
        let second = BackendLockStore::new(backend.clone()).await?;
        let runtime = SessionRuntime::new(backend);
        let guard = SessionGuard::admit(
            &runtime, context.clone(), first.check_guarded("alice").await?, context.expires_at(),
        ).await?;
        let cancel = guard.cancellation_token();
        let mut child = tokio::process::Command::new("sleep")
            .arg("120").kill_on_drop(true).spawn()?;
        let pid = child.id().ok_or("missing owned child pid")?;
        let (entered, cleanup_entered) = oneshot::channel();
        let (release, cleanup) = oneshot::channel();
        let (reaped, observed_reap) = oneshot::channel();
        let lease = RuntimeLease::start(guard, async move {
            cancel.cancelled().await;
            entered.send(()).map_err(|_| Error::internal("cleanup observer lost"))?;
            cleanup.await.map_err(Error::internal)?;
            child.start_kill().map_err(Error::unavailable)?;
            child.wait().await.map_err(Error::unavailable)?;
            reaped.send(()).map_err(|_| Error::internal("reap observer lost"))?;
            Ok(())
        });
        let locking = tokio::spawn(async move {
            second.create_audited(
                Lock::new("alice", "runtime incident"), audit,
                AuditIntent::new(
                    AuditEvent::new("lock.created").for_operation("lease-revocation", "commit"),
                    vec![], None,
                ),
            ).await
        });
        timeout(Duration::from_secs(2), cleanup_entered).await??;
        assert!(!lease.is_live());
        assert!(crate::layers::process_identity(pid)?.is_some());
        assert!(!locking.is_finished(), "revocation cannot acknowledge a live resource");
        Ok(Self { runtime, lease, locking, release, reaped: observed_reap, pid })
    }
}

#[tokio::test]
async fn cancelled_stop_waiter_does_not_lose_join_ownership() -> TestResult {
    let Fixture { runtime, lease, locking, release, reaped, pid } = Fixture::revoking().await?;
    assert!(timeout(Duration::from_millis(20), lease.stop()).await.is_err());
    release.send(()).map_err(|_| "physical cleanup owner lost")?;
    timeout(Duration::from_secs(2), reaped).await??;
    assert!(crate::layers::process_identity(pid)?.is_none());
    timeout(Duration::from_secs(2), lease.stop()).await??;
    timeout(Duration::from_secs(2), locking).await???;
    lease.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn cleanup_timeout_never_becomes_a_false_stopped_acknowledgement() -> TestResult {
    let Fixture { runtime, lease, locking, release, reaped, pid } = Fixture::revoking().await?;
    assert!(timeout(Duration::from_secs(4), lease.stop()).await?.is_err());
    assert!(crate::layers::process_identity(pid)?.is_some());
    assert!(timeout(Duration::from_secs(3), locking).await??.is_err());
    // The guard's deadline must not abort the autonomous physical cleanup.
    release.send(()).map_err(|_| "cleanup was aborted with its bounded waiter")?;
    timeout(Duration::from_secs(2), reaped).await??;
    assert!(crate::layers::process_identity(pid)?.is_none());
    // Late physical completion is not retroactive source acknowledgement.
    assert!(lease.stop().await.is_err());
    runtime.shutdown().await?;
    Ok(())
}

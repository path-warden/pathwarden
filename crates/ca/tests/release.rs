use pw_audit::{BackendLog, Log};
use pw_backend::{Backend, Item, MemoryBackend};
use pw_ca::{CaType, CertAuthority, Encryptor, Issuer};
use pw_test_support::TestResult;
use std::sync::Arc;

async fn changed_snapshot() -> pw_errs::Result<(CertAuthority, Arc<dyn Backend>, Arc<dyn Log>)> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let authority = CertAuthority::load_or_init(
        "snapshot-test",
        Encryptor::from_master(b"snapshot-test-only")?,
        backend.clone(),
        audit.clone(),
    )
    .await?;
    let snapshot = backend.get("/ca/tls").await?;
    // Replacing the envelope must invalidate its authorization even when the body
    // still claims the old accepted revision and release reference.
    backend.put(Item::new(snapshot.key, snapshot.value)).await?;
    Ok((authority, backend, audit))
}

#[tokio::test]
async fn restart_rejects_replaced_snapshot_with_old_release() -> TestResult {
    let (_, backend, audit) = changed_snapshot().await?;
    let result = CertAuthority::load_or_init(
        "snapshot-test",
        Encryptor::from_master(b"snapshot-test-only")?,
        backend,
        audit,
    )
    .await;
    assert!(
        matches!(result, Err(pw_errs::Error::AccessDenied(_))),
        "restarted authority accepted an unaudited snapshot revision"
    );
    Ok(())
}

#[tokio::test]
async fn live_publisher_rejects_replaced_snapshot_with_old_release() -> TestResult {
    let (authority, _, _) = changed_snapshot().await?;
    assert!(
        matches!(
            authority.ca_certs(CaType::Tls).await,
            Err(pw_errs::Error::AccessDenied(_))
        ),
        "live authority published after its snapshot authorization changed"
    );
    Ok(())
}

use super::*;
use pw_backend::{Backend, MemoryBackend};
use pw_locks::{BackendLockStore, LockStore};
use pw_test_support::TestResult;
use std::sync::Arc;

#[tokio::test]
async fn backpressure_preserves_freshness_and_both_half_closes() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend);
    let context = crate::guard::tests::authenticated().await?;
    let guard = SessionGuard::admit(&runtime, context.clone(), locks.check_guarded("alice").await?, context.expires_at()).await?;
    let start = Start { version: VERSION, id: guard.id().to_owned(),
        expires_ms: guard.expires_at().duration_since(UNIX_EPOCH)?.as_millis().try_into()?,
        request: Request { protocol: Protocol::Egress, app_assertion: None } };
    let (source_app, source_io, source_consumed) = stream::pair();
    let (remote_app, remote_io, remote_consumed) = stream::pair();
    let (source_wire, remote_wire) = tokio::io::duplex(MAX_DATA * 4);
    let source_task = AbortOnDropHandle::new(tokio::spawn(source(source_wire, source_io, start,
        guard.authority_status(), guard.cancellation_token(), guard.execution_audit()?, source_consumed)));
    let (read, write) = tokio::io::split(remote_wire);
    let mut frames = reader(read);
    let (kind, bytes) = unpack(frames.next().await)?;
    assert_eq!(kind, START);
    let start: Start = serde_json::from_slice(&bytes)?;
    let (lease, mut observed) = watch::channel(None);
    let (fresh, fresh_rx) = oneshot::channel();
    let (admitted_tx, admitted) = oneshot::channel();
    let (stopped_tx, stopped) = oneshot::channel();
    let (_audit_tx, audit_requests) = mpsc::channel(8);
    let receiver_task = AbortOnDropHandle::new(tokio::spawn(receiver(frames, write, remote_io,
        ReceiverControl { id: start.id, lease, fresh, admitted, stopped, audit_requests, consumed: remote_consumed })));
    tokio::time::timeout(CONTINUITY_DEADLINE, fresh_rx).await??;
    admitted_tx.send(()).map_err(|_| "admission owner exited")?;
    let (mut source_read, mut source_write) = tokio::io::split(source_app);
    let (mut remote_read, mut remote_write) = tokio::io::split(remote_app);
    let size = MAX_DATA * 17 + 31;
    let writes = AbortOnDropHandle::new(tokio::spawn(async move {
        tokio::try_join!(async {
            source_write.write_all(&vec![0x31; size]).await?;
            source_write.shutdown().await
        }, async {
            remote_write.write_all(&vec![0x97; size]).await?;
            remote_write.shutdown().await
        })?;
        Ok::<(), std::io::Error>(())
    }));
    // Both applications stop reading longer than the freshness lease. Wire control
    // must remain live even though both data directions have exhausted their capacity.
    tokio::time::sleep(CONTINUITY_DEADLINE + HEARTBEAT_INTERVAL).await;
    assert!(!writes.is_finished(), "bounded queues must backpressure both writers");
    observed.has_changed()?;
    let deadline = *observed.borrow_and_update();
    assert!(deadline.is_some_and(|deadline| deadline > Instant::now()),
        "application backpressure must not starve source freshness");
    let mut at_source = Vec::new();
    let mut at_remote = Vec::new();
    tokio::time::timeout(CONTINUITY_DEADLINE, async {
        tokio::try_join!(source_read.read_to_end(&mut at_source), remote_read.read_to_end(&mut at_remote))?;
        Ok::<(), std::io::Error>(())
    }).await??;
    writes.await??;
    assert_eq!(at_source, vec![0x97; size]);
    assert_eq!(at_remote, vec![0x31; size]);
    drop(source_read);
    drop(remote_read);
    stopped_tx.send(()).map_err(|_| "remote stop owner exited")?;
    tokio::time::timeout(CONTINUITY_DEADLINE, receiver_task).await???;
    tokio::time::timeout(CONTINUITY_DEADLINE, source_task).await???;
    guard.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

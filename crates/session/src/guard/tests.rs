use super::*;
use pw_audit::{AuditEvent, AuditIntent, BackendLog};
use pw_backend::{Item, MemoryBackend};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_test_support::{required, TestResult};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

pub(crate) async fn authenticated() -> TestResult<AuthContext> {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate()?;
    let server =
        CertificateParams::new(vec!["guard.test".into()])?.signed_by(&server_key, &issuer)?;
    let client_key = KeyPair::generate()?;
    let mut client_params = CertificateParams::new(Vec::<String>::new())?;
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "alice");
    client_params.distinguished_name = name;
    let authority_oid = pw_identity::OID_SUBJECT_AUTHORITY
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<Vec<u64>, _>>()?;
    client_params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &authority_oid,
            serde_json::to_vec(&[Condition::Absent {
                key: pw_locks::revocation::subject_key("alice"),
            }])?,
        ));
    let client = client_params.signed_by(&client_key, &issuer)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der().to_vec()))?;
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            pw_tls::crypto_provider(),
        ).build()?;
    let server = rustls::ServerConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(server.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )?;
    let client = rustls::ClientConfig::builder_with_provider(pw_tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(client.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
        )?;
    let transport = pw_test_support::transport_context(server, client, "guard.test", None).await?;
    required(transport.auth_context().cloned(), "mutual TLS context")
}

async fn echo(mut stream: DuplexStream) -> Result<()> {
    let mut byte = [0];
    loop {
        let read = stream.read(&mut byte).await.map_err(Error::internal)?;
        if read == 0 {
            return Ok(());
        }
        stream.write_all(&byte).await.map_err(Error::internal)?;
    }
}

async fn exchange(stream: &mut DuplexStream) -> TestResult {
    stream.write_all(b"x").await?;
    let mut byte = [0];
    stream.read_exact(&mut byte).await?;
    assert_eq!(byte, *b"x");
    Ok(())
}

async fn closed(stream: &mut DuplexStream) -> TestResult {
    let mut byte = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), stream.read(&mut byte)).await??,
        0
    );
    Ok(())
}

#[tokio::test]
async fn second_replica_lock_waits_for_stream_and_cleanup() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let first = BackendLockStore::new(backend.clone()).await?;
    let second = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend.clone());
    let context = authenticated().await?;
    let guard = SessionGuard::admit(
        &runtime,
        context.clone(),
        first.check_guarded("alice").await?,
        context.expires_at(),
    )
    .await?;
    let (release, cleanup) = tokio::sync::oneshot::channel();
    let guard = guard.with_cleanup(async move { cleanup.await.map_err(Error::internal) });
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(echo(stream)));
    exchange(&mut client).await?;
    let audit = Arc::new(BackendLog::new(backend));
    let locking = tokio::spawn(async move {
        second
            .create_audited(
                Lock::new("alice", "incident"),
                audit,
                AuditIntent::new(
                    AuditEvent::new("lock.created").for_operation("guard-replica-lock", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await
    });
    closed(&mut client).await?;
    assert!(
        !locking.is_finished(),
        "administrative success must wait for physical cleanup"
    );
    release.send(()).map_err(|_| "cleanup receiver lost")?;
    tokio::time::timeout(Duration::from_secs(5), locking).await???;
    assert!(serving.await?.is_err());
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn cancelled_before_start_still_joins_cleanup_without_releasing_bytes() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend);
    let context = authenticated().await?;
    let guard = SessionGuard::admit(
        &runtime, context.clone(), locks.check_guarded("alice").await?, context.expires_at(),
    ).await?;
    let (entered, cleanup_entered) = tokio::sync::oneshot::channel();
    let (release, cleanup_release) = tokio::sync::oneshot::channel();
    let guard = guard.with_cleanup(async move {
        entered.send(()).map_err(|_| Error::internal("cleanup observer lost"))?;
        cleanup_release.await.map_err(Error::internal)
    });
    guard.cancellation_token().cancel();
    let (mut client, mut stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(async move {
        stream.write_all(b"unauthorized").await.map_err(Error::internal)
    }));
    tokio::time::timeout(Duration::from_secs(2), cleanup_entered).await??;
    closed(&mut client).await?;
    assert!(!serving.is_finished(), "cancelled admission returned before joined cleanup");
    release.send(()).map_err(|_| "cleanup receiver lost")?;
    assert!(tokio::time::timeout(Duration::from_secs(2), serving).await??.is_err());
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn stop_proof_distinguishes_work_denial_from_failed_cleanup() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend);
    let context = authenticated().await?;
    let guard = SessionGuard::admit(
        &runtime, context.clone(), locks.check_guarded("alice").await?, context.expires_at(),
    ).await?;
    let result = guard.run_with_stop_proof(async {
        Err(Error::access_denied("upstream denied the request"))
    }).await?;
    assert!(matches!(result, Err(Error::AccessDenied(_))));
    let guard = SessionGuard::admit(
        &runtime, context.clone(), locks.check_guarded("alice").await?, context.expires_at(),
    ).await?.with_cleanup(async { Err(Error::unavailable("physical cleanup failed")) });
    assert!(matches!(guard.run_with_stop_proof(async { Ok(()) }).await, Err(Error::Unavailable(_))));
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn monitor_task_exit_stops_owned_transport() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend);
    let context = authenticated().await?;
    let guard = SessionGuard::admit(
        &runtime,
        context.clone(),
        locks.check_guarded("alice").await?,
        context.expires_at(),
    )
    .await?;
    let monitor = required(guard.monitor.as_ref(), "guard monitor")?.abort_handle();
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(echo(stream)));
    exchange(&mut client).await?;
    monitor.abort();
    closed(&mut client).await?;
    assert!(matches!(serving.await?, Err(Error::Unavailable(_))));
    runtime.shutdown().await?;
    Ok(())
}

struct SnapshotOnReplay(Arc<dyn Backend>);

#[async_trait::async_trait]
impl Backend for SnapshotOnReplay {
    async fn create(&self, item: Item) -> Result<Item> {
        self.0.create(item).await
    }
    async fn put(&self, item: Item) -> Result<Item> {
        self.0.put(item).await
    }
    async fn get(&self, key: &str) -> Result<Item> {
        self.0.get(key).await
    }
    async fn delete(&self, key: &str) -> Result<()> {
        self.0.delete(key).await
    }
    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        self.0.delete_range(start, end).await
    }
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        self.0.get_range(start, end, limit).await
    }
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item> {
        self.0.compare_and_swap(expected, replace).await
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<pw_backend::ChangeCursor>,
    ) -> Result<pw_backend::PositionedWatch> {
        let mut positioned = self.0.subscribe_after(prefix, cursor).await?;
        if prefix == "/" && cursor.is_some() {
            let watermark = self.0.watermark(&[]).await?;
            positioned.snapshot = Some(pw_backend::Snapshot {
                items: Vec::new(),
                revision: watermark.revision,
                cursor: watermark.cursor,
            });
        }
        Ok(positioned)
    }
    async fn conditional_batch(
        &self,
        batch: pw_backend::Batch,
    ) -> Result<pw_backend::BatchReceipt> {
        self.0.conditional_batch(batch).await
    }
    async fn watermark(&self, checks: &[Condition]) -> Result<pw_backend::BackendWatermark> {
        self.0.watermark(checks).await
    }
    async fn close(&self) -> Result<()> {
        self.0.close().await
    }
}

#[tokio::test]
async fn rejected_monitor_does_not_leave_an_unstoppable_session() -> TestResult {
    let backend: Arc<dyn Backend> = Arc::new(SnapshotOnReplay(MemoryBackend::new()));
    let runtime = SessionRuntime::new(backend.clone());
    let locks = BackendLockStore::new(backend.clone()).await?;
    let context = authenticated().await?;
    assert!(SessionGuard::admit(
        &runtime,
        context.clone(),
        locks.check_guarded("alice").await?,
        context.expires_at(),
    )
    .await
    .is_err());
    tokio::time::timeout(
        Duration::from_secs(2),
        locks.create_audited(
            Lock::new("alice", "incident"),
            Arc::new(BackendLog::new(backend)),
            AuditIntent::new(
                AuditEvent::new("lock.created").for_operation("rejected-guard-lock", "commit"),
                Vec::new(),
                None,
            ),
        ),
    )
    .await??;
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn source_safety_cutoff_stops_a_healthy_stream() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend);
    let context = authenticated().await?;
    let guard = SessionGuard::admit(
        &runtime,
        context,
        locks.check_guarded("alice").await?,
        SystemTime::now() + Duration::from_millis(200),
    )
    .await?;
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(echo(stream)));
    exchange(&mut client).await?;
    closed(&mut client).await?;
    assert!(matches!(serving.await?, Err(Error::Unauthenticated(_))));
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn policy_revision_change_stops_a_healthy_stream() -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    backend
        .create(Item::new("/guard_test/policy", b"allow".to_vec()))
        .await?;
    let policy = backend.get("/guard_test/policy").await?;
    let locks = BackendLockStore::new(backend.clone()).await?;
    let runtime = SessionRuntime::new(backend.clone());
    let context = authenticated().await?;
    let mut checks = locks.check_guarded("alice").await?;
    checks.add_conditions(vec![Condition::Revision {
        key: policy.key,
        revision: policy.revision,
    }]);
    let guard =
        SessionGuard::admit(&runtime, context.clone(), checks, context.expires_at()).await?;
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(echo(stream)));
    exchange(&mut client).await?;
    backend
        .put(Item::new("/guard_test/policy", b"deny".to_vec()))
        .await?;
    closed(&mut client).await?;
    assert!(serving.await?.is_err());
    runtime.shutdown().await?;
    Ok(())
}

async fn dependent_authority_cleanup(fail_cleanup: bool) -> TestResult {
    let source: Arc<dyn Backend> = MemoryBackend::new();
    let dependent: Arc<dyn Backend> = MemoryBackend::new();
    let source_locks = BackendLockStore::new(source.clone()).await?;
    let dependent_locks = BackendLockStore::new(dependent.clone()).await?;
    let replica = BackendLockStore::new(dependent.clone()).await?;
    let runtime = SessionRuntime::new(source);
    let dependent_runtime = SessionRuntime::new(dependent.clone());
    let context = authenticated().await?;
    let primary = SessionGuard::admit(
        &runtime,
        context.clone(),
        source_locks.check_guarded("alice").await?,
        context.expires_at(),
    )
    .await?;
    let secondary = SessionGuard::admit(
        &dependent_runtime,
        context.clone(),
        dependent_locks.check_guarded("alice").await?,
        context.expires_at(),
    )
    .await?;
    let (release, cleanup) = tokio::sync::oneshot::channel();
    let (mut peer, owned_transport) = tokio::io::duplex(128);
    let guard = primary
        .require_authority(secondary)?
        .with_cleanup(async move {
            let result = cleanup.await.map_err(Error::internal);
            drop(owned_transport);
            result?;
            if fail_cleanup {
                Err(Error::unavailable("injected physical cleanup failure"))
            } else {
                Ok(())
            }
        });
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(echo(stream)));
    exchange(&mut client).await?;
    let audit = Arc::new(BackendLog::new(dependent));
    let mut locking = tokio::spawn(async move {
        replica
            .create_audited(
                Lock::new("alice", "incident"),
                audit,
                AuditIntent::new(
                    AuditEvent::new("lock.created")
                        .for_operation("dependent-authority-lock", "commit"),
                    Vec::new(),
                    None,
                ),
            )
            .await
    });
    closed(&mut client).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut locking)
            .await
            .is_err(),
        "dependent authority must not acknowledge while the shared transport is still owned"
    );
    release.send(()).map_err(|_| "cleanup receiver lost")?;
    let result = tokio::time::timeout(Duration::from_secs(6), locking).await??;
    if fail_cleanup {
        assert!(
            result.is_err(),
            "failed physical cleanup must leave administrative revocation incomplete"
        );
        assert!(
            matches!(
                dependent_locks.check_guarded("alice").await,
                Err(Error::AccessDenied(_))
            ),
            "the emergency lock must remain committed despite an incomplete acknowledgement"
        );
    } else {
        result?;
    }
    closed(&mut peer).await?;
    assert!(serving.await?.is_err());
    runtime.shutdown().await?;
    dependent_runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn dependent_authority_cannot_acknowledge_before_transport_cleanup() -> TestResult {
    dependent_authority_cleanup(false).await
}

#[tokio::test]
async fn dependent_authority_drop_cannot_acknowledge_failed_cleanup() -> TestResult {
    dependent_authority_cleanup(true).await
}

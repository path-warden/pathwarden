use super::*;
use pw_errs::Error;
use pw_session::guard::{SessionGuard, SessionRuntime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn scim_deactivation_waits_for_descendant_stream_cleanup() -> TestResult {
    let (state, ca) = build().await?;
    let mut transport = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    for subject in ["child", "grandchild"] {
        let source = required(transport.auth_context(), "verified source")?;
        let fingerprint = required(source.certificate_fingerprint(), "source fingerprint")?;
        let origin =
            pw_ca::credential_origin(state.backend.as_ref(), state.audit.as_ref(), fingerprint)
                .await?;
        let pair = ca
            .issue_tls(TlsCertReq {
                host_binding: None,
                operation_id: format!("delegate-{subject}"),
                actor: "fixture".into(),
                username: subject.into(),
                roles: vec!["viewer".into()],
                traits: Default::default(),
                cluster: "test".into(),
                ttl: Duration::from_secs(300),
                expires: Some(origin.expires),
                renewable: false,
                bot_name: None,
                pinned_ip: None,
                route_to_app: None,
                route_to_cluster: None,
                bot_instance: None,
                generation: None,
                mfa_verified: false,
                route_to_database: None,
                checks: origin.authority_conditions(),
            })
            .await?;
        transport = transport_from_pair(&ca, &pair.cert_pem, &pair.key_pem).await?;
    }
    let context = required(
        transport.auth_context().cloned(),
        "verified account context",
    )?;
    let runtime = SessionRuntime::new(state.backend.clone());
    let checks = state.locks.check_guarded("grandchild").await?;
    let guard =
        SessionGuard::admit(&runtime, context.clone(), checks, context.expires_at()).await?;
    let (release, cleanup) = tokio::sync::oneshot::channel();
    let guard = guard.with_cleanup(async move { cleanup.await.map_err(pw_errs::Error::internal) });
    let (mut client, stream) = tokio::io::duplex(128);
    let serving = tokio::spawn(guard.run_until_cancelled(async move {
        let (mut input, mut output) = tokio::io::split(stream);
        tokio::io::copy(&mut input, &mut output)
            .await
            .map(|_| ())
            .map_err(pw_errs::Error::internal)
    }));
    client.write_all(b"x").await?;
    let mut byte = [0];
    client.read_exact(&mut byte).await?;
    assert_eq!(byte, *b"x");
    let request = scim_req(
        "POST",
        "/scim/v2/Users",
        Some(serde_json::json!({"userName": "alice", "active": false})),
    )?;
    let disabling = tokio::spawn(async move {
        send(&state, request)
            .await
            .map_err(|error| error.to_string())
    });
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(4), client.read(&mut byte)).await??,
        0
    );
    assert!(
        !disabling.is_finished(),
        "deactivation acknowledged before cleanup"
    );
    release
        .send(())
        .map_err(|_| "cleanup receiver disappeared")?;
    let (status, body) = tokio::time::timeout(Duration::from_secs(5), disabling).await???;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(serving.await?.is_err());
    runtime.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn account_reactivation_cannot_revive_parent_or_derived_certificate() -> TestResult {
    let (state, ca) = build().await?;
    let parent = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let issue = |transport: &pw_identity::TransportContext| -> TestResult<_> {
        let mut request = post("/auth/v1/issue/tls", serde_json::json!({"ttl_secs": 600}))?;
        request.extensions_mut().insert(transport.clone());
        Ok(request)
    };
    let (status, body) = send(&state, issue(&parent)?).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let certificate: CertResp = serde_json::from_slice(&body)?;
    let derived = transport_from_pair(&ca, &certificate.cert_pem, &certificate.key_pem).await?;
    for active in [false, true] {
        let request = scim_req(
            "POST",
            "/scim/v2/Users",
            Some(serde_json::json!({"userName": "alice", "active": active})),
        )?;
        let (status, body) = send(&state, request).await?;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        for old in [&parent, &derived] {
            assert_eq!(send(&state, issue(old)?).await?.0, StatusCode::FORBIDDEN);
        }
    }
    let fresh = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let (status, body) = send(&state, issue(&fresh)?).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    Ok(())
}

/// Pause the first transaction after all admission reads, before the backend evaluates its
/// predicates. Administrative requests use the underlying replica and can commit in that gap.
struct PausedBatchBackend {
    inner: Arc<dyn pw_backend::Backend>,
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl pw_backend::Backend for PausedBatchBackend {
    async fn create(&self, item: pw_backend::Item) -> pw_errs::Result<pw_backend::Item> {
        self.inner.create(item).await
    }
    async fn put(&self, item: pw_backend::Item) -> pw_errs::Result<pw_backend::Item> {
        self.inner.put(item).await
    }
    async fn get(&self, key: &str) -> pw_errs::Result<pw_backend::Item> {
        self.inner.get(key).await
    }
    async fn delete(&self, key: &str) -> pw_errs::Result<()> {
        self.inner.delete(key).await
    }
    async fn delete_range(&self, start: &str, end: &str) -> pw_errs::Result<()> {
        self.inner.delete_range(start, end).await
    }
    async fn get_range(
        &self,
        start: &str,
        end: &str,
        limit: usize,
    ) -> pw_errs::Result<Vec<pw_backend::Item>> {
        self.inner.get_range(start, end, limit).await
    }
    async fn compare_and_swap(
        &self,
        expected: pw_backend::Item,
        replace: pw_backend::Item,
    ) -> pw_errs::Result<pw_backend::Item> {
        self.inner.compare_and_swap(expected, replace).await
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<pw_backend::ChangeCursor>,
    ) -> pw_errs::Result<pw_backend::PositionedWatch> {
        self.inner.subscribe_after(prefix, cursor).await
    }
    async fn conditional_batch(
        &self,
        batch: pw_backend::Batch,
    ) -> pw_errs::Result<pw_backend::BatchReceipt> {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.entered.notify_one();
            self.resume.notified().await;
        }
        self.inner.conditional_batch(batch).await
    }
    async fn watermark(
        &self,
        checks: &[pw_backend::Condition],
    ) -> pw_errs::Result<pw_backend::BackendWatermark> {
        self.inner.watermark(checks).await
    }
    async fn close(&self) -> pw_errs::Result<()> {
        self.inner.close().await
    }
}

#[tokio::test]
async fn scim_deactivation_fences_an_inflight_session_enrollment() -> TestResult {
    let (state, ca) = build().await?;
    let transport = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let context = required(
        transport.auth_context().cloned(),
        "verified account context",
    )?;
    let paused = Arc::new(PausedBatchBackend {
        inner: state.backend.clone(),
        armed: std::sync::atomic::AtomicBool::new(true),
        entered: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let runtime = Arc::new(SessionRuntime::new(paused.clone()));
    let admitting_runtime = runtime.clone();
    let checks = state.locks.check_guarded("alice").await?;
    let admitting = tokio::spawn(async move {
        SessionGuard::admit(
            &admitting_runtime,
            context.clone(),
            checks,
            context.expires_at(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), paused.entered.notified()).await?;
    let response = send(
        &state,
        scim_req(
            "POST",
            "/scim/v2/Users",
            Some(serde_json::json!({"userName": "alice", "active": false})),
        )?,
    )
    .await;
    paused.resume.notify_one();
    let (status, body) = response?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let admitted = tokio::time::timeout(Duration::from_secs(2), admitting).await??;
    assert!(
        matches!(
            admitted,
            Err(Error::AlreadyExists(_) | Error::AccessDenied(_))
        ),
        "an enrollment prepared before deactivation must not commit after its cutoff"
    );
    runtime.shutdown().await?;
    Ok(())
}

use super::*;

async fn host_state() -> TestResult<(Arc<AuthState>, Arc<CertAuthority>)> {
    let (mut state, ca) = build_state(false).await?;
    let token = AllowedToken::from_plaintext("host-token", vec!["pathways-host".into()], 4)?
        .authorize(
            state.backend.clone(),
            state.audit.clone(),
            "host-fixture-token",
            "fixture",
        )
        .await?;
    let validator = Arc::new(TokenValidator::new(vec![token], state.backend.clone()));
    required(Arc::get_mut(&mut state), "unique host fixture")?.validator = validator;
    Ok((state, ca))
}

async fn enroll(state: &Arc<AuthState>) -> TestResult<pw_authclient::IssuedIdentity> {
    let (status, body) = send(
        state,
        post(
            "/auth/v1/hosts/enroll",
            serde_json::json!({
                "host_id": "host-a", "backend": "firecracker", "labels": {"zone": "private"},
                "profile_sha256": "a".repeat(64), "token": "host-token"
            }),
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    Ok(serde_json::from_slice(&body)?)
}

async fn possessed_post(
    state: &Arc<AuthState>,
    transport: &pw_identity::TransportContext,
    path: &str,
    body: serde_json::Value,
) -> TestResult<(StatusCode, Vec<u8>)> {
    let mut request = post(path, body)?;
    request.extensions_mut().insert(transport.clone());
    send(state, request).await
}

async fn live_host_guard(
    state: &AuthState,
    transport: &pw_identity::TransportContext,
) -> TestResult<(
    Arc<pw_session::guard::SessionRuntime>,
    pw_session::guard::SessionGuard,
)> {
    let source = required(transport.auth_context(), "possessed host")?;
    let binding = required(source.certificate(), "host certificate")?.validate_host_identity()?;
    let item = state.backend.get(&pw_identity::host_binding_key(&binding.host_id)).await?;
    let mut checks = state.locks.check_guarded(&binding.host_id).await?;
    checks.add_conditions(vec![
        pw_backend::Condition::Revision { key: item.key, revision: item.revision },
        pw_backend::Condition::Present {
            key: pw_identity::host_lease_live_key(&binding.host_id, &binding.lease_id),
        },
    ]);
    let runtime = Arc::new(pw_session::guard::SessionRuntime::new(state.backend.clone()));
    let guard = pw_session::guard::SessionGuard::admit(
        &runtime, source.clone(), checks, source.expires_at(),
    ).await?;
    Ok((runtime, guard))
}

#[tokio::test]
async fn host_renewal_preserves_claims_and_new_generation_fences_old_certificate() -> TestResult {
    let (state, ca) = host_state().await?;
    let enrolled = enroll(&state).await?;
    let transport = transport_from_pair(&ca, &enrolled.cert_pem, &enrolled.key_pem).await?;
    let auth = required(transport.auth_context(), "possessed host identity")?;
    let cert = required(auth.certificate(), "host certificate")?;
    let initial = cert.validate_host_identity()?.clone();
    let (runtime, guard) = live_host_guard(&state, &transport).await?;
    assert_eq!(initial.host_id, "host-a");
    assert_eq!(initial.backend, "firecracker");
    assert_eq!(
        initial.labels.get("zone").map(String::as_str),
        Some("private")
    );
    assert_eq!(initial.profile_sha256, "a".repeat(64));
    assert!(cert.bot_instance.is_none());

    let (status, body) = possessed_post(
        &state,
        &transport,
        "/auth/v1/hosts/lease",
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let lease: pw_authclient::HostLeaseResponse = serde_json::from_slice(&body)?;
    assert_eq!(lease.lease.binding, initial);
    assert!(lease.lease.expires_at <= cert.not_after);
    assert!(lease.lease.expires_at <= std::time::SystemTime::now() + Duration::from_secs(15));

    let (status, body) = possessed_post(
        &state,
        &transport,
        "/auth/v1/hosts/renew",
        serde_json::json!({"advance_generation": false}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let renewed: pw_authclient::IssuedIdentity = serde_json::from_slice(&body)?;
    let current = transport_from_pair(&ca, &renewed.cert_pem, &renewed.key_pem).await?;
    let current_auth = required(current.auth_context(), "renewed possession")?;
    assert_eq!(
        required(current_auth.certificate(), "renewed certificate")?.validate_host_identity()?,
        &initial
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(!guard.cancellation_token().is_cancelled(), "lease renewal revoked a live host");

    let (status, body) = possessed_post(
        &state,
        &current,
        "/auth/v1/hosts/renew",
        serde_json::json!({"advance_generation": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let advanced: pw_authclient::IssuedIdentity = serde_json::from_slice(&body)?;
    let next = transport_from_pair(&ca, &advanced.cert_pem, &advanced.key_pem).await?;
    let next_auth = required(next.auth_context(), "next-generation possession")?;
    let binding = required(next_auth.certificate(), "next-generation certificate")?
        .validate_host_identity()?;
    assert_eq!(binding.generation, initial.generation + 1);
    assert_ne!(binding.lease_id, initial.lease_id);
    assert_eq!(binding.labels, initial.labels);
    assert_eq!(binding.profile_sha256, initial.profile_sha256);
    assert_eq!(binding.backend, initial.backend);
    tokio::time::timeout(Duration::from_secs(3), guard.cancellation_token().cancelled()).await?;
    guard.stop().await?;
    runtime.shutdown().await?;
    for path in ["/auth/v1/hosts/lease", "/auth/v1/hosts/renew"] {
        let (status, _) = possessed_post(
            &state,
            &transport,
            path,
            serde_json::json!({"advance_generation": true}),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) =
        possessed_post(&state, &next, "/auth/v1/hosts/lease", serde_json::json!({})).await?;
    assert_eq!(status, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn expired_host_lease_requires_generation_advance_and_node_certificate_is_not_host_authority(
) -> TestResult {
    let (state, ca) = host_state().await?;
    let enrolled = enroll(&state).await?;
    let transport = transport_from_pair(&ca, &enrolled.cert_pem, &enrolled.key_pem).await?;
    let (runtime, guard) = live_host_guard(&state, &transport).await?;
    tokio::time::timeout(Duration::from_secs(18), guard.cancellation_token().cancelled()).await?;
    guard.stop().await?;
    runtime.shutdown().await?;
    for path in ["/auth/v1/hosts/lease", "/auth/v1/hosts/renew"] {
        let (status, _) = possessed_post(
            &state,
            &transport,
            path,
            serde_json::json!({"advance_generation": false}),
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let node = verified_cert(&ca, "ordinary-node", vec!["node".into()], false, None).await?;
    let (status, _) = possessed_post(
        &state,
        &node,
        "/auth/v1/hosts/renew",
        serde_json::json!({"advance_generation": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = possessed_post(
        &state,
        &transport,
        "/auth/v1/hosts/renew",
        serde_json::json!({"advance_generation": true}),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    Ok(())
}

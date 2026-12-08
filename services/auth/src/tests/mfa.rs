use super::*;
use pw_audit::{AuditEvent, AuditIntent, AuditReceipt, Log, ReleaseRef};
use pw_backend::{Backend, Batch, BatchReceipt};
use pw_identity::TransportContext;
use pw_webauthn::{AssertionResponse, BackendManager, Challenge, Credential, UserVerification};
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::sync::atomic::{AtomicU8, Ordering};

const RP: &str = "cluster.example.com";

struct Device {
    key: EcdsaKeyPair,
    rng: ring::rand::SystemRandom,
}

impl Device {
    fn new() -> TestResult<Self> {
        let rng = ring::rand::SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| std::io::Error::other("WebAuthn key generation failed"))?;
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), &rng)
                .map_err(|_| std::io::Error::other("WebAuthn key import failed"))?;
        Ok(Self { key, rng })
    }

    fn credential(&self) -> TestResult<Credential> {
        use ciborium::value::Value;
        let point = self.key.public_key().as_ref();
        let key = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(2.into())),
            (Value::Integer(3.into()), Value::Integer((-7).into())),
            (Value::Integer((-1).into()), Value::Integer(1.into())),
            (
                Value::Integer((-2).into()),
                Value::Bytes(point[1..33].to_vec()),
            ),
            (
                Value::Integer((-3).into()),
                Value::Bytes(point[33..65].to_vec()),
            ),
        ]);
        let mut public_key_cose = Vec::new();
        ciborium::ser::into_writer(&key, &mut public_key_cose)?;
        Ok(Credential {
            id: "auth-device".into(),
            public_key_cose,
            sign_count: 0,
            name: "security-key".into(),
        })
    }

    fn assertion(&self, challenge: &Challenge, flags: u8) -> TestResult<AssertionResponse> {
        let mut authenticator_data = ring::digest::digest(&ring::digest::SHA256, RP.as_bytes())
            .as_ref()
            .to_vec();
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&1u32.to_be_bytes());
        let client_data_json = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&challenge.challenge),
            "origin": format!("https://{RP}")
        }))?;
        let mut signed = authenticator_data.clone();
        signed.extend_from_slice(
            ring::digest::digest(&ring::digest::SHA256, &client_data_json).as_ref(),
        );
        let signature = self
            .key
            .sign(&self.rng, &signed)
            .map_err(|_| std::io::Error::other("WebAuthn assertion signing failed"))?;
        Ok(AssertionResponse {
            credential_id: "auth-device".into(),
            authenticator_data,
            client_data_json,
            signature: signature.as_ref().to_vec(),
        })
    }
}

// Fail at the actual durable ceremony boundary, not at a fake WebAuthn verifier.
struct CeremonyAudit {
    inner: Arc<dyn Log>,
    fault: AtomicU8,
}

#[async_trait::async_trait]
impl Log for CeremonyAudit {
    async fn emit(&self, event: AuditEvent) -> pw_errs::Result<AuditReceipt> {
        self.inner.emit(event).await
    }
    async fn stage(&self, intent: AuditIntent, batch: Batch) -> pw_errs::Result<BatchReceipt> {
        self.inner.stage(intent, batch).await
    }
    async fn accept(&self, release: &ReleaseRef) -> pw_errs::Result<AuditReceipt> {
        self.inner.accept(release).await
    }
    async fn commit(&self, intent: AuditIntent, batch: Batch) -> pw_errs::Result<AuditReceipt> {
        let fault = self.fault.swap(0, Ordering::SeqCst);
        if fault == 1 {
            return Err(pw_errs::Error::unavailable(
                "injected audit outage before commit",
            ));
        }
        let result = self.inner.commit(intent, batch).await?;
        if fault == 2 {
            return Err(pw_errs::Error::unavailable(
                "injected response loss after ceremony commit",
            ));
        }
        Ok(result)
    }
    async fn check_release(&self, release: &ReleaseRef) -> pw_errs::Result<AuditReceipt> {
        self.inner.check_release(release).await
    }
    fn is_bound_to(&self, backend: &dyn Backend) -> bool {
        self.inner.is_bound_to(backend)
    }
    async fn search(&self, kind: Option<String>, limit: usize) -> pw_errs::Result<Vec<AuditEvent>> {
        self.inner.search(kind, limit).await
    }
}

async fn fixture(fault: u8) -> TestResult<(Arc<AuthState>, Arc<CertAuthority>, Device)> {
    let (mut state, ca) = build().await?;
    let manager = Arc::new(BackendManager::new(
        state.backend.clone(),
        RP,
        Arc::new(CeremonyAudit {
            inner: state.audit.clone(),
            fault: AtomicU8::new(fault),
        }),
        UserVerification::Required,
    ));
    let device = Device::new()?;
    pw_webauthn::Manager::store_credential(manager.as_ref(), "alice", device.credential()?).await?;
    Arc::get_mut(&mut state)
        .ok_or_else(|| std::io::Error::other("fixture state unexpectedly shared"))?
        .webauthn = manager;
    Ok((state, ca, device))
}

async fn challenge(state: &Arc<AuthState>, source: &TransportContext) -> TestResult<Challenge> {
    let mut request = post_with_key(
        "/auth/v1/webauthn/challenges",
        "self-challenge",
        serde_json::json!({}),
    )?;
    request.extensions_mut().insert(source.clone());
    let (status, body) = send(state, request).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let challenge: Challenge = serde_json::from_slice(&body)?;
    assert_eq!(challenge.username, "alice");
    assert_eq!(challenge.user_verification, UserVerification::Required);
    Ok(challenge)
}

fn issue(
    source: &TransportContext,
    key: Option<&str>,
    challenge: &Challenge,
    response: &AssertionResponse,
    ttl: u64,
) -> TestResult<http::Request<axum::body::Body>> {
    let mut request = http::Request::builder()
        .method("POST")
        .uri("/auth/v1/issue/mfa")
        .extension(source.clone())
        .header("content-type", "application/json");
    if let Some(key) = key {
        request = request.header("idempotency-key", key);
    }
    Ok(request.body(axum::body::Body::from(serde_json::to_vec(
        &serde_json::json!({
            "challenge_id": challenge.id, "response": response, "ttl_secs": ttl
        }),
    )?))?)
}

#[tokio::test]
async fn signed_flags_are_required_before_auth_can_mint_mfa() -> TestResult {
    let (state, ca, device) = fixture(0).await?;
    let source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let challenge = challenge(&state, &source).await?;
    let issued_before = state
        .audit
        .search(Some("cert.issued".into()), 0)
        .await?
        .len();
    for (key, flags) in [("absent-presence", 0x04), ("absent-verification", 0x01)] {
        let assertion = device.assertion(&challenge, flags)?;
        let (status, body) = send(
            &state,
            issue(&source, Some(key), &challenge, &assertion, 600)?,
        )
        .await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(serde_json::from_slice::<CertResp>(&body).is_err());
    }
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        issued_before
    );
    assert_eq!(
        state.webauthn.list_credentials("alice").await?[0].sign_count,
        0
    );
    let assertion = device.assertion(&challenge, 0x05)?;
    let started = SystemTime::now();
    let (status, body) = send(
        &state,
        issue(
            &source,
            Some("verified-step-up"),
            &challenge,
            &assertion,
            600,
        )?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let pair: CertResp = serde_json::from_slice(&body)?;
    let certificate = parse_cert_der(&pw_ca::pem_to_der(&pair.cert_pem)?)?;
    assert_eq!(certificate.identity.username, "alice");
    assert_eq!(certificate.identity.roles, vec!["viewer"]);
    assert!(certificate.identity.mfa_verified);
    assert!(!certificate.renewable);
    assert!(certificate.not_after > started + Duration::from_secs(120));
    assert!(certificate.not_after <= started + Duration::from_secs(600));
    let events = state.audit.search(Some("mfa.verified".into()), 0).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].fields.get("user").map(String::as_str),
        Some("alice")
    );
    Ok(())
}

#[tokio::test]
async fn audit_failure_before_ceremony_commit_cannot_mint_a_certificate() -> TestResult {
    let (state, ca, device) = fixture(1).await?;
    let source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let challenge = challenge(&state, &source).await?;
    let assertion = device.assertion(&challenge, 0x05)?;
    let issued_before = state
        .audit
        .search(Some("cert.issued".into()), 0)
        .await?
        .len();
    let (status, body) = send(
        &state,
        issue(&source, Some("audit-outage"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(serde_json::from_slice::<CertResp>(&body).is_err());
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        issued_before
    );
    assert_eq!(
        state.webauthn.list_credentials("alice").await?[0].sign_count,
        0
    );
    let (status, body) = send(
        &state,
        issue(&source, Some("audit-outage"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        state.webauthn.list_credentials("alice").await?[0].sign_count,
        1
    );
    Ok(())
}

#[tokio::test]
async fn committed_ceremony_recovers_before_signing_and_after_http_response_loss() -> TestResult {
    let (state, ca, device) = fixture(2).await?;
    let source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let challenge = challenge(&state, &source).await?;
    let assertion = device.assertion(&challenge, 0x05)?;
    let (missing, _) = send(&state, issue(&source, None, &challenge, &assertion, 600)?).await?;
    assert_eq!(missing, StatusCode::BAD_REQUEST);
    assert_eq!(
        state.webauthn.list_credentials("alice").await?[0].sign_count,
        0
    );
    let issued_before = state
        .audit
        .search(Some("cert.issued".into()), 0)
        .await?
        .len();
    let (lost, body) = send(
        &state,
        issue(&source, Some("recover-mfa"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(lost, StatusCode::SERVICE_UNAVAILABLE);
    assert!(serde_json::from_slice::<CertResp>(&body).is_err());
    assert_eq!(
        state.webauthn.list_credentials("alice").await?[0].sign_count,
        1
    );
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        issued_before
    );
    let (status, original) = send(
        &state,
        issue(&source, Some("recover-mfa"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&original)
    );
    let (status, retry) = send(
        &state,
        issue(&source, Some("recover-mfa"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{}",
        String::from_utf8_lossy(&retry)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&retry)?;
    assert_eq!(outcome["code"], "operation_indeterminate");
    assert_eq!(outcome["fresh_authorization_required"], true);
    assert!(
        serde_json::from_slice::<CertResp>(&retry).is_err(),
        "a lost private key is not blindly re-released"
    );
    assert_eq!(
        state
            .audit
            .search(Some("cert.issued".into()), 0)
            .await?
            .len(),
        issued_before + 1
    );
    assert_eq!(
        send(
            &state,
            issue(&source, Some("recover-mfa"), &challenge, &assertion, 601)?
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let mut changed = assertion.clone();
    changed.signature[0] ^= 1;
    assert_eq!(
        send(
            &state,
            issue(&source, Some("recover-mfa"), &challenge, &changed, 600)?
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    let other_source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    assert_eq!(
        send(
            &state,
            issue(
                &other_source,
                Some("recover-mfa"),
                &challenge,
                &assertion,
                600
            )?
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            &state,
            issue(
                &source,
                Some("another-operation"),
                &challenge,
                &assertion,
                600
            )?
        )
        .await?
        .0,
        StatusCode::FORBIDDEN
    );
    Ok(())
}

#[tokio::test]
async fn mfa_preserves_the_app_route_and_short_parent_expiry() -> TestResult {
    let (state, ca) = build_app().await?;
    let device = Device::new()?;
    state
        .webauthn
        .store_credential("alice", device.credential()?)
        .await?;
    let source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let mut app_request = post(
        "/auth/v1/issue/tls/app",
        serde_json::json!({
            "app_name": "grafana", "session_id": "mfa-app-source", "ttl_secs": 60
        }),
    )?;
    app_request.extensions_mut().insert(source);
    let (status, body) = send(&state, app_request).await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let pair: CertResp = serde_json::from_slice(&body)?;
    let parent = parse_cert_der(&pw_ca::pem_to_der(&pair.cert_pem)?)?;
    let route = required(parent.route_to_app.clone(), "scoped parent route")?;
    let scoped = transport_from_pair(&ca, &pair.cert_pem, &pair.key_pem).await?;
    let challenge = challenge(&state, &scoped).await?;
    let assertion = device.assertion(&challenge, 0x05)?;
    let (status, body) = send(
        &state,
        issue(&scoped, Some("scoped-mfa"), &challenge, &assertion, 600)?,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let result: CertResp = serde_json::from_slice(&body)?;
    let child = parse_cert_der(&pw_ca::pem_to_der(&result.cert_pem)?)?;
    assert_eq!(child.route_to_app, Some(route));
    assert_eq!(child.identity.roles, parent.identity.roles);
    assert!(child.identity.mfa_verified);
    assert!(!child.renewable);
    assert!(child.not_after <= parent.not_after);
    Ok(())
}

use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::Digest;

#[tokio::test]
async fn native_app_approval_binds_target_and_is_single_use() -> TestResult {
    let (state, _, native, session_id) = headless::native_fixture().await?;
    let signer = Ed25519KeyPair::from_seed_unchecked(&[41; 32]).map_err(|_| "app signing key")?;
    let target_digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(
        "fixture-app",
        0u16,
        session_id.as_str(),
        "test",
        60u64,
    ))?));
    let action_digest = hex::encode(sha2::Sha256::digest(b"app.connect"));
    let intent = pw_authclient::NativeActionRequest {
        target_digest,
        action_digest,
        context: "app".into(),
        kind: "app".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: Some(headless::native_operation(
            native.source_binding(),
            "issue_app",
            "app-op",
        )),
        ttl_secs: 60,
    };
    let mut start = post(
        "/auth/v1/actions/native/start",
        serde_json::to_value(&intent)?,
    )?;
    start.extensions_mut().insert(native.clone());
    let (status, bytes) = send(&state, start).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let challenge: pw_authclient::NativeActionStart = serde_json::from_slice(&bytes)?;
    let signature = signer.sign(&pw_authclient::Client::verify_native_signing_payload(
        &challenge, &intent,
    )?);
    pw_adminops::actions::approve_provider(
        &state.backend,
        &challenge.id,
        &pw_sso::registry::FreshAuthentication {
            username: "alice".into(),
            subject_binding: "work|alice".into(),
        },
        vec![],
    )
    .await?;

    let issue_body = serde_json::json!({
        "app_name": "fixture-app",
        "target_port": 0,
        "session_id": session_id,
        "ttl_secs": 60,
        "challenge_id": challenge.id,
        "requester_signature": signature.as_ref(),
    });
    let mut wrong_port = post_with_key(
        "/auth/v1/issue/tls/app",
        "app-op",
        serde_json::json!({ "app_name": "fixture-app", "target_port": 5432, "session_id": session_id, "ttl_secs": 60, "challenge_id": challenge.id, "requester_signature": signature.as_ref() }),
    )?;
    wrong_port.extensions_mut().insert(native.clone());
    assert!(send(&state, wrong_port).await?.0.is_client_error());

    let mut wrong_alias = post_with_key(
        "/auth/v1/issue/tls/app",
        "app-op",
        serde_json::json!({ "app_name": "app.internal", "target_port": 0, "session_id": session_id, "ttl_secs": 60, "challenge_id": challenge.id, "requester_signature": signature.as_ref() }),
    )?;
    wrong_alias.extensions_mut().insert(native.clone());
    assert!(send(&state, wrong_alias).await?.0.is_client_error());

    let mut issue = post_with_key("/auth/v1/issue/tls/app", "app-op", issue_body.clone())?;
    issue.extensions_mut().insert(native.clone());
    let (status, bytes) = send(&state, issue).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let response: CertResp = serde_json::from_slice(&bytes)?;
    let cert = pw_identity::parse_cert_der(&pw_ca::pem_to_der(&response.cert_pem)?)?;
    let route = required(cert.route_to_app, "signed app route")?;
    assert_eq!(route.name, "fixture-app");
    assert_eq!(route.target_port, 0);

    let mut replay = post_with_key("/auth/v1/issue/tls/app", "app-op", issue_body)?;
    replay.extensions_mut().insert(native);
    assert!(send(&state, replay).await?.0.is_client_error());
    Ok(())
}

#[tokio::test]
async fn ordinary_app_read_profile_keeps_legacy_issuance() -> TestResult {
    let (state, ca) = build_app().await?;
    let source = verified_cert(&ca, "alice", vec!["viewer".into()], false, None).await?;
    let mut request = post(
        "/auth/v1/issue/tls/app",
        serde_json::json!({ "app_name": "grafana", "target_port": 3000, "session_id": "ordinary-app" }),
    )?;
    request.extensions_mut().insert(source);
    let (status, bytes) = send(&state, request).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    Ok(())
}

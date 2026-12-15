use super::*;
use axum::{body::Body, http::Request};
use pw_ca::workload::Purpose;
use serde_json::{json, Value};

#[tokio::test]
async fn workload_control_drain_requires_admin_and_independent_checkpoint() -> TestResult {
    let (mut state, ca) = build_state(true).await?;
    let local = required(Arc::get_mut(&mut state), "unique test authority")?;
    local.workload_trust_domain = Some("test".into());
    local.workload_issuer_requested = true;
    state
        .backend
        .create(pw_backend::Item::new(
            "/workload_identity/trust_domain",
            b"test".to_vec(),
        ))
        .await?;
    state
        .backend
        .create(pw_backend::Item::new(
            "/workload_identity/enabled",
            br#""pending""#,
        ))
        .await?;
    ca.init_workload_signers("test").await?;
    let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
    let viewer = verified_cert(&ca, "reader", vec!["viewer".into()], false, None).await?;
    let request = |caller: &pw_identity::TransportContext, input: Value| -> TestResult<_> {
        let mut r = post("/auth/v1/workload/control", input)?;
        r.extensions_mut().insert(caller.clone());
        Ok(r)
    };
    let status = send(&state, request(&viewer, json!({"action":"drain"}))?)
        .await?
        .0;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let signer = ca.active_workload_signer("test", Purpose::Jwt).await?;
    let (s, b) = send(&state, request(&admin, json!({"action":"drain"}))?).await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    assert!(state
        .backend
        .watermark(signer.authority_conditions())
        .await
        .is_err());
    assert!(ca
        .active_workload_signer("test", Purpose::Jwt)
        .await
        .is_err());
    let (s, b) = send(
        &state,
        request(&admin, json!({"action":"status","purpose":"jwt"}))?,
    )
    .await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let pinned: Value = serde_json::from_slice(&b)?;
    let mut resume = json!({"action":"resume","drain_operation":pinned["drain_operation"],"drain_revision":pinned["drain_revision"],"checkpoint":pinned["checkpoint"],"bundle_sha256":"incorrect"});
    let s = send(&state, request(&admin, resume.clone())?).await?.0;
    assert!(!s.is_success());
    assert!(ca
        .active_workload_signer("test", Purpose::Jwt)
        .await
        .is_err());
    state
        .backend
        .put(pw_backend::Item::new(
            "/workload_identity/enabled",
            br#""suspended""#.to_vec(),
        ))
        .await?;
    resume["bundle_sha256"] = pinned["bundle_sha256"].clone();
    resume["drain_revision"] = "forged".into();
    let s = send(&state, request(&admin, resume.clone())?).await?.0;
    assert!(
        !s.is_success(),
        "forged suspended marker resume unexpectedly succeeded"
    );
    resume["drain_revision"] = pinned["drain_revision"].clone();
    let (s, b) = send(&state, request(&admin, resume)?).await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    ca.active_workload_signer("test", Purpose::Jwt).await?;

    let (s, b) = send(&state, request(&admin, json!({"action":"drain"}))?).await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let (s, b) = send(
        &state,
        request(&admin, json!({"action":"status","purpose":"jwt"}))?,
    )
    .await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    let disabled_pinned: Value = serde_json::from_slice(&b)?;
    required(Arc::get_mut(&mut state), "unique test authority")?.workload_issuer_requested = false;
    let disabled_resume = json!({"action":"resume","drain_operation":disabled_pinned["drain_operation"],"drain_revision":disabled_pinned["drain_revision"],"checkpoint":disabled_pinned["checkpoint"],"bundle_sha256":disabled_pinned["bundle_sha256"]});
    let s = send(&state, request(&admin, disabled_resume.clone())?)
        .await?
        .0;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(ca
        .active_workload_signer("test", Purpose::Jwt)
        .await
        .is_err());
    required(Arc::get_mut(&mut state), "unique test authority")?.workload_issuer_requested = true;
    let (s, b) = send(&state, request(&admin, disabled_resume)?).await?;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    ca.active_workload_signer("test", Purpose::Jwt).await?;
    Ok(())
}

/// Run against a real projected child. A public bundle or an old watch cursor alone
/// must not satisfy the switch barrier; require the exact enrolled pod's current proof.
pub(super) async fn qualify_rotation(
    state: &Arc<AuthState>,
    admin: &pw_identity::TransportContext,
    child: &pw_identity::TransportContext,
    proof: &str,
    foreign_proof: &str,
) -> TestResult {
    let ctx = child.auth_context().ok_or("missing child auth context")?;
    let grant = crate::workload_issuer::admit_child(state, ctx).await?;
    let profile = state
        .workload_bot_profiles
        .values()
        .next()
        .ok_or("missing issuance profile")?;
    let expiry = grant.verify_assertion(profile, proof, SystemTime::now())?;
    assert!(grant
        .verify_assertion(profile, proof, expiry + Duration::from_secs(1))
        .is_err());
    let instance = grant.observer_id();
    let post_as =
        |caller: &pw_identity::TransportContext, path: &str, input: Value| -> TestResult<_> {
            let mut req = post(path, input)?;
            req.extensions_mut().insert(caller.clone());
            Ok(req)
        };
    let control = "/auth/v1/workload/control";
    let snapshot = "/auth/v1/workload/snapshot/test";
    let ack = "/auth/v1/workload/observers/ack";
    for purpose in ["x509", "jwt"] {
        for input in [
            json!({"action":"register","purpose":purpose,"binding":profile.name,"instance_id":instance}),
            json!({"action":"publish","purpose":purpose,"rotation":"roll"}),
        ] {
            let (s, b) = send(state, post_as(admin, control, input)?).await?;
            assert_eq!(
                s,
                StatusCode::OK,
                "control: {}",
                String::from_utf8_lossy(&b)
            );
        }
        let probe = Request::builder()
            .uri("/auth/v1/workload/readiness")
            .extension(admin.clone())
            .body(Body::empty())?;
        let (s, b) = send(state, probe).await?;
        assert_eq!(
            s,
            StatusCode::OK,
            "ordinary overlap must keep issuers ready"
        );
        let probe: pw_authclient::workload_svid::WorkloadReadiness = serde_json::from_slice(&b)?;
        assert!(probe.ready && probe.signer_not_after.is_some() && probe.high_water.is_some());
        let input = json!({"action":"switch","purpose":purpose,"rotation":"roll"});
        assert!(!send(state, post_as(admin, control, input.clone())?)
            .await?
            .0
            .is_success());
        let (s, b) = send(
            state,
            post_as(child, snapshot, json!({"assertion_jwt":proof}))?,
        )
        .await?;
        assert_eq!(
            s,
            StatusCode::OK,
            "snapshot: {}",
            String::from_utf8_lossy(&b)
        );
        let view: Value = serde_json::from_slice(&b)?;
        let pending = &view["pending_acks"][0];
        assert_eq!(pending["observer_id"], instance);
        assert_eq!(pending["purpose"], purpose);
        assert!(!send(
            state,
            post_as(
                child,
                ack,
                json!({"view":pending,"assertion_jwt":foreign_proof})
            )?
        )
        .await?
        .0
        .is_success());
        let (s, b) = send(
            state,
            post_as(child, ack, json!({"view":pending,"assertion_jwt":proof}))?,
        )
        .await?;
        assert_eq!(
            s,
            StatusCode::NO_CONTENT,
            "ack: {}",
            String::from_utf8_lossy(&b)
        );
        let (s, b) = send(state, post_as(admin, control, input)?).await?;
        assert_eq!(s, StatusCode::OK, "switch: {}", String::from_utf8_lossy(&b));
        assert!(!send(
            state,
            post_as(
                child,
                snapshot,
                json!({"after":view["cursor"],"assertion_jwt":proof})
            )?
        )
        .await?
        .0
        .is_success());
    }
    Ok(())
}

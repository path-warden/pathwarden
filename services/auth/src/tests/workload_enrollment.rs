use super::*;
use axum::body::Body;
use http::{Request, StatusCode};
use pw_backend::Item;
use pw_credentials::{bot_instance_key, bot_key, BotRecord};
use pw_join::K8sBotProfile;
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tower::ServiceExt;

fn fixture(path: &Path, name: &str) -> TestResult<String> {
    let value = std::fs::read_to_string(path.join(name))?;
    if value.trim().is_empty() {
        return Err(std::io::Error::other(format!("empty WI03 fixture {name}")).into());
    }
    Ok(value.trim().to_owned())
}

/// Exercises the projected assertion and caller-held ML-DSA CSR through two Auth router replicas.
/// This intentionally requires the operator-provided k3s fixture and is never part of the default
/// unit run: the shell qualification lane supplies signed assertions; keys stay in this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn workload_real_projection() -> TestResult {
    let root = std::env::var_os("PATHWARD_WI03_FIXTURE")
        .ok_or_else(|| std::io::Error::other("PATHWARD_WI03_FIXTURE is required"))?;
    let root = Path::new(&root);
    let issuer = fixture(root, "issuer.txt")?;
    let jwks_text = fixture(root, "jwks.json")?;
    let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_str(&jwks_text)?;
    let namespace = fixture(root, "namespace.txt")?;
    let service_account = fixture(root, "service-account.txt")?;
    let service_account_uid = fixture(root, "service-account-uid.txt")?;
    let pod_uid = fixture(root, "pod-uid.txt")?;
    let join = fixture(root, "join.jwt")?;
    let issue = fixture(root, "issue.jwt")?;
    let second_issue = fixture(root, "second-issue.jwt")?;
    let second_pod = fixture(root, "second-pod-uid.txt")?;
    let second_join = fixture(root, "second-join.jwt")?;
    let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let csr = CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    let second_key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
    let second_csr = CertificateParams::default()
        .serialize_request(&second_key)?
        .pem()?;
    let boundary = std::env::var_os("PATHWARD_WI11_BOUNDARY").is_some();
    let (mut state, _ca) = if boundary {
        let backend =
            pw_backend_pg::PgBackend::connect(&std::env::var("PATHWARD_WI11_DATABASE_URL")?)
                .await?;
        let (state, ca, _) = build_state_webauthn_inner(backend, true, None, None).await?;
        (state, ca)
    } else {
        build().await?
    };
    required(Arc::get_mut(&mut state), "unique WI03 fixture state")?.workload_trust_domain =
        Some("test".into());
    let role = pw_rbac::Role {
        name: "workload-issuer".into(),
        allow: vec![pw_rbac::Rule {
            resources: vec![pw_rbac::ResourceKind::WorkloadIdentity],
            actions: vec![
                pw_rbac::Action::Read,
                pw_rbac::Action::List,
                pw_rbac::Action::Issue,
            ],
            labels: pw_rbac::LabelSelector(
                [("team".into(), "payments".into())].into_iter().collect(),
            ),
        }],
        deny: Vec::new(),
        session_ttl: None,
        delegated_step_up: Vec::new(),
        require_mfa: false,
    };
    pw_adminops::roles::create(
        &state.roles,
        &state.audit,
        "fixture",
        role,
        "wi03-role",
        Vec::new(),
    )
    .await?;
    let profile = K8sBotProfile::new(
        "local",
        "1",
        issuer,
        jwks,
        namespace.clone(),
        service_account.clone(),
        service_account_uid.clone(),
        Duration::from_secs(120),
    )?
    .with_bot("payments", "workload-issuer")
    .bind(
        state.backend.clone(),
        state.audit.clone(),
        "wi03-profile-bind",
        "fixture",
    )
    .await?;
    let _profile_fence = profile.authority_condition().await?;
    let profile_name = profile.name.clone();
    required(Arc::get_mut(&mut state), "unique WI03 profile state")?
        .workload_bot_profiles
        .insert(profile_name, Arc::new(profile));
    state
        .backend
        .create(Item::new(
            bot_key("payments"),
            serde_json::to_vec(&BotRecord {
                name: "payments".into(),
                permitted_roles: vec!["workload-issuer".into()],
                last_join_time: SystemTime::now(),
            })?,
        ))
        .await?;
    if let Some(binary) = std::env::var_os("PATHWARD_WI08_CONNECTOR") {
        return super::workload_live::qualify(&state, &_ca, root, Path::new(&binary)).await;
    }
    let replica_b_backend = state.backend.clone();
    let replica_b_audit: Arc<dyn pw_audit::Log> =
        Arc::new(pw_audit::BackendLog::new(replica_b_backend.clone()));
    let replica_b_locks =
        Arc::new(pw_locks::BackendLockStore::new(replica_b_backend.clone()).await?);
    let replica_b_roles = pw_rbac::BackendRoleStore::new(
        replica_b_backend.clone(),
        replica_b_audit.clone(),
        Vec::new(),
    )
    .await?;
    let replica_b_ca = Arc::new(
        CertAuthority::load_or_init(
            "test",
            pw_ca::Encryptor::from_master(b"unit-key")?,
            replica_b_backend.clone(),
            replica_b_audit.clone(),
        )
        .await?,
    );
    let mut replica_b_profile = state
        .workload_bot_profiles
        .values()
        .next()
        .ok_or("missing WI03 profile")?
        .as_ref()
        .clone();
    replica_b_profile = replica_b_profile
        .bind(
            replica_b_backend.clone(),
            replica_b_audit.clone(),
            "wi03-replica-b-profile",
            "fixture",
        )
        .await?;
    replica_b_profile.authority_condition().await?;
    let replica_b_name = replica_b_profile.name.clone();
    let replica_b_state = Arc::new(AuthState {
        workload_trust_domain: state.workload_trust_domain.clone(),
        workload_issuer_requested: state.workload_issuer_requested,
        workload_bot_profiles: [(replica_b_name, Arc::new(replica_b_profile))]
            .into_iter()
            .collect(),
        ca: replica_b_ca,
        validator: state.validator.clone(),
        rate: state.rate.clone(),
        locks: replica_b_locks,
        registry: state.registry.clone(),
        backend: replica_b_backend,
        audit: replica_b_audit,
        web_sessions: state.web_sessions.clone(),
        webauthn: state.webauthn.clone(),
        scim_token: state.scim_token.clone(),
        assignment_writers: state.assignment_writers.clone(),
        workforce_readers: Default::default(),
        generic_workforce: Default::default(),
        entra_workforce: Default::default(),
        aws_assignments: Default::default(),
        scim_credentials: Default::default(),
        group_role_bindings: state.group_role_bindings.clone(),
        cluster: state.cluster.clone(),
        sso_routing: state.sso_routing.clone(),
        app_proxy_peers: state.app_proxy_peers.clone(),
        credentials: state.credentials.clone(),
        join_cert_ttl: state.join_cert_ttl,
        pathways: state.pathways.clone(),
        checker: replica_b_roles.checker(),
        roles: replica_b_roles,
        providers: state.providers.clone(),
        trust: state.trust.clone(),
        recovery_peers: state.recovery_peers.clone(),
        fed_tokens: state.fed_tokens.clone(),
        persistent_ca: state.persistent_ca,
        proxy_public_addr: state.proxy_public_addr.clone(),
        proxy_sni: state.proxy_sni.clone(),
        kube_endpoint: state.kube_endpoint.as_ref().map(|endpoint| KubeEndpoint {
            cluster: endpoint.cluster.clone(),
            public_addr: endpoint.public_addr.clone(),
        }),
        k8s_join: state.k8s_join.clone(),
    });
    // Two independently initialized Auth replicas share only durable backend state.
    let replica_a = || router(state.clone());
    let replica_b = || router(replica_b_state.clone());
    let request = |assertion: String, csr: String, operation: &str| -> TestResult<Request<Body>> {
        Ok(Request::builder()
            .method("POST")
            .uri("/auth/v1/workload/enroll")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&serde_json::json!({
                "binding": "local",
                "operation_id": operation,
                "assertion_jwt": assertion,
                "csr_pem": csr,
            }))?))?)
    };

    let response = if boundary {
        // This check needs one enrolled holder, not competing enrollment writers.
        replica_a()
            .oneshot(request(join.clone(), csr.clone(), "wi03-real-1")?)
            .await?
    } else {
        let (first, racing) = tokio::join!(
            replica_a().oneshot(request(join.clone(), csr.clone(), "wi03-real-1")?),
            replica_b().oneshot(request(join.clone(), csr.clone(), "wi03-real-1")?),
        );
        let (first, racing) = (first?, racing?);
        if first.status().is_success() {
            first
        } else {
            racing
        }
    };
    assert!(
        response.status().is_success(),
        "fixture enrollment: HTTP {}",
        response.status()
    );
    let first_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(response.into_body(), usize::MAX).await?)?;
    let parent_key = key.serialize_pem();
    let parent_transport = transport_from_pair(
        &_ca,
        first_body["cert_pem"].as_str().ok_or("missing cert")?,
        &parent_key,
    )
    .await?;
    let child = workload_release::qualify(
        &state,
        &_ca,
        &parent_transport,
        &pod_uid,
        &issue,
        &join,
        &second_issue,
    )
    .await?;
    if boundary || std::env::var_os("PATHWARD_WI04_RACE").is_some() {
        return Ok(());
    }
    let renew_request = |transport: &pw_identity::TransportContext,
                         assertion: String,
                         csr: String,
                         operation: &str,
                         instance_id: &str,
                         generation: u64|
     -> TestResult<Request<Body>> {
        Ok(Request::builder()
            .method("POST")
            .uri("/auth/v1/workload/renew")
            .header("content-type", "application/json")
            .header("idempotency-key", operation)
            .extension(transport.clone())
            .body(Body::from(serde_json::to_vec(&serde_json::json!({
                "binding": "local",
                "operation_id": operation,
                "assertion_jwt": assertion,
                "csr_pem": csr,
                "instance_id": instance_id,
                "generation": generation,
                "pod_uid": pod_uid,
            }))?))?)
    };
    assert!(
        first_body.get("key_pem").is_none(),
        "Auth must never return CSR private key material"
    );

    let retry = replica_b()
        .oneshot(request(join.clone(), csr.clone(), "wi03-real-1")?)
        .await?;
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "same operation retry rejected"
    );
    let retry_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(retry.into_body(), usize::MAX).await?)?;
    assert_eq!(retry_body["cert_pem"], first_body["cert_pem"]);

    let instance_id = first_body["instance_id"]
        .as_str()
        .ok_or("missing instance")?;
    let generation = first_body["generation"]
        .as_u64()
        .ok_or("missing generation")?;
    let renewed = replica_a()
        .oneshot(renew_request(
            &parent_transport,
            join.clone(),
            csr.clone(),
            "wi03-renew-1",
            instance_id,
            generation,
        )?)
        .await?;
    assert_eq!(
        renewed.status(),
        StatusCode::OK,
        "enrollment renewal rejected"
    );
    let renewed_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(renewed.into_body(), usize::MAX).await?)?;
    let retry = replica_b()
        .oneshot(renew_request(
            &parent_transport,
            join.clone(),
            csr.clone(),
            "wi03-renew-1",
            instance_id,
            generation,
        )?)
        .await?;
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "lost renewal response was not recoverable"
    );
    let retry_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(retry.into_body(), usize::MAX).await?)?;
    assert!(renewed_body["cert_pem"] == retry_body["cert_pem"]);
    workload_release::obsolete(&state, &child).await?;
    let stale = replica_b()
        .oneshot(renew_request(
            &parent_transport,
            join.clone(),
            csr.clone(),
            "wi03-renew-stale",
            instance_id,
            generation.saturating_add(1),
        )?)
        .await?;
    assert!(stale.status().is_client_error(), "stale generation renewed");
    let old_child = replica_a()
        .oneshot(renew_request(
            &parent_transport,
            join.clone(),
            second_csr.clone(),
            "wi03-renew-old-child",
            instance_id,
            generation,
        )?)
        .await?;
    assert!(
        old_child.status().is_client_error(),
        "old child CSR renewed"
    );
    let replacement = replica_b()
        .oneshot(request(second_join, second_csr.clone(), "wi03-real-2")?)
        .await?;
    assert_eq!(
        replacement.status(),
        StatusCode::OK,
        "new pod enrollment rejected"
    );
    let replacement_body: Value =
        serde_json::from_slice(&axum::body::to_bytes(replacement.into_body(), usize::MAX).await?)?;
    assert_ne!(replacement_body["instance_id"], first_body["instance_id"]);
    assert_ne!(replacement_body["cert_pem"], first_body["cert_pem"]);

    let same_pod_rekey = replica_a()
        .oneshot(request(join.clone(), second_csr.clone(), "wi03-real-3")?)
        .await?;
    assert!(
        same_pod_rekey.status().is_client_error(),
        "same pod accepted a different CSR"
    );
    let wrong_audience = replica_a()
        .oneshot(request(issue, csr.clone(), "wi03-real-4")?)
        .await?;
    assert!(
        wrong_audience.status().is_client_error(),
        "issue-audience proof accepted for enrollment"
    );
    let wrong_recipient = replica_a()
        .oneshot(request(second_issue, csr.clone(), "wi03-real-5")?)
        .await?;
    assert!(
        wrong_recipient.status().is_client_error(),
        "different pod issue projection accepted"
    );
    state
        .backend
        .delete(&bot_instance_key("payments", instance_id))
        .await?;
    let revoked_retry = replica_b()
        .oneshot(request(join.clone(), csr.clone(), "wi03-real-1")?)
        .await?;
    assert!(
        revoked_retry.status().is_client_error(),
        "revoked instance replayed original enrollment"
    );
    let revoked = replica_b()
        .oneshot(renew_request(
            &parent_transport,
            join,
            csr,
            "wi03-renew-revoked",
            instance_id,
            generation,
        )?)
        .await?;
    assert!(
        revoked.status().is_client_error(),
        "revoked instance renewed"
    );
    assert_eq!(namespace, "wi03");
    assert_eq!(service_account, "payments");
    assert!(!second_pod.is_empty());
    Ok(())
}

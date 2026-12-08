use super::*;
use pw_sso::{registry as sso, resource::SsoConnectorResource};
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::Digest;

// The upstream callback is outside this test. Supply its authenticated result at the
// completed-login boundary; all session, certificate, connector and spend checks are real.
struct FixtureProvider;
#[async_trait::async_trait]
impl sso::ProviderFactory for FixtureProvider {
    async fn build(
        &self,
        _: &SsoConnectorResource,
        _: sso::ResolvedConnectorSecrets,
    ) -> pw_errs::Result<Arc<dyn sso::SsoProvider>> {
        Ok(Arc::new(Self))
    }
}
#[async_trait::async_trait]
impl sso::SsoProvider for FixtureProvider {
    async fn begin(&self, _: sso::BeginLogin) -> Result<sso::LoginStart, sso::ProviderError> {
        Err(sso::ProviderError {
            category: sso::ProviderErrorCategory::Protocol,
            message: "no upstream in this test".into(),
        })
    }
    async fn complete(
        &self,
        _: sso::CallbackInput,
    ) -> Result<sso::Authentication, sso::ProviderError> {
        Err(sso::ProviderError {
            category: sso::ProviderErrorCategory::Protocol,
            message: "no upstream in this test".into(),
        })
    }
    async fn diagnose(&self) -> sso::DiagnosticReport {
        sso::DiagnosticReport {
            connector: "work".into(),
            passed: false,
            category: Some(sso::ProviderErrorCategory::Protocol),
        }
    }
}

pub(super) async fn native_fixture() -> TestResult<(
    Arc<AuthState>,
    Arc<CertAuthority>,
    pw_identity::TransportContext,
    String,
)> {
    let (state, ca) = build_with_pathway_read_policy(true).await?;
    pw_adminops::relays::provision_relay(
        &state.backend,
        &state.audit,
        "fixture",
        pw_adminops::relays::ProvisionRelayReq {
            node_name: "app-relay".into(),
            roles: vec!["node".into()],
            apps: vec![pw_adminops::relays::AppEntryDto {
                name: "fixture-app".into(),
                uri: "tcp://app.internal:5432".into(),
                tcp_ports: Vec::new(),
                tls_ca_pems: Vec::new(),
                cluster_hostname: Some("app.internal".into()),
                required_roles: Vec::new(),
            }],
            ttl_secs: 3600,
        },
        &pw_adminops::relays::ProxyParams {
            proxy_addr: "proxy:443".into(),
            proxy_sni: "proxy".into(),
        },
        "app-fixture",
        Vec::new(),
    )
    .await?;
    let resource = serde_json::from_value(serde_json::json!({
        "schema_version":1,"revision":0,"name":"work","enabled":true,"kind":"oidc",
        "issuer":"https://work.test","client_id":"client","client_secret":"fixture-secret",
        "redirect_uri":"https://proxy/web/sso/work/callback","scopes":["openid","email"],
        "username_claim":"sub","groups_claim":"groups",
        "mappings":[{"claim":"groups","value":"users","roles":["pathway-user"]}]
    }))?;
    let roles = ["pathway-user".to_owned()].into_iter().collect();
    let installed = pw_adminops::sso::put_connector(
        &state.backend,
        &resource,
        &roles,
        &state.audit,
        "fixture",
        pw_adminops::OperationContext {
            operation_id: "install-work".to_owned(),
            checks: vec![],
        },
    )
    .await?;
    state
        .providers
        .start_backend(
            state.backend.clone(),
            state.audit.clone(),
            vec![],
            roles,
            Arc::new(sso::SecretMapResolver::new([(
                "fixture-secret".into(),
                "fixture-value".into(),
            )])?),
            Arc::new(FixtureProvider),
        )
        .await?;
    let devices = pw_websession::device_login::DeviceLoginStore::new(
        state.backend.clone(),
        state.audit.clone(),
    )?;
    let key = rcgen::KeyPair::generate()?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    let pending = devices
        .create_for_with_return_and_csr(
            Some("work".into()),
            Some(installed.revision),
            None,
            Some(csr),
        )
        .await?;
    let id = pw_identity::Identity {
        username: "alice".into(),
        roles: vec!["pathway-user".into()],
        traits: std::collections::BTreeMap::from([("logins".into(), vec!["alice".into()])]),
        mfa_verified: false,
    };
    let browser = pw_test_support::anonymous_transport_context(None).await?;
    let subject = "work|alice";
    let flow = "pathway-headless-login";
    let provider = state
        .providers
        .provider_authority("work", installed.revision)
        .await?;
    let login = pw_websession::CompletedLogin {
        identity: id,
        connector_id: "work".into(),
        connector_revision: Some(installed.revision),
        authentication_methods: vec!["oidc".into()],
        oidc_subject_binding: Some(subject.into()),
        saml_subject_binding: None,
        saml_logout: None,
        source_binding: browser.source_binding().into(),
        source_ip: None,
        credential_expires_at: SystemTime::now() + Duration::from_secs(3600),
        flow_id: flow.into(),
        checks: provider.checks.conditions().to_vec(),
        login_token_id: Some(pending.token_id.clone()),
    };
    let grant = state.web_sessions.complete_login(flow, login).await?;
    let (_, session) = state.web_sessions.issue(flow, &grant).await?;
    let delivery = devices
        .poll(&pending.token_id, &pending.poll_secret)
        .await?;
    assert!(delivery.key_pem.is_none());
    let native = verified_identity(
        &ca,
        &required(delivery.cert_pem, "native certificate")?,
        &key.serialize_pem(),
    )
    .await?;
    Ok((state, ca, native, session.id))
}

#[tokio::test]
async fn native_approval_releases_one_pathway_read() -> TestResult {
    let (state, _, native, session_id) = native_fixture().await?;
    let subject = "work|alice";
    let owner = required(native.auth_context(), "verified native identity")?;
    let orch = required(state.pathways.as_ref(), "Pathway orchestrator")?;
    let spec = serde_json::json!({"spec":{"backend":"mock","image":{"kernel_rootfs":{"kernel":"k","rootfs":"r"}},"vcpus":1,"mem_mib":256,"disk_mib":512,"network":"in_memory","egress":{"mode":"unrestricted","allowed":[]},"ttl_secs":600},"roles":[]});
    let a = orch
        .create(
            owner,
            "create-a",
            serde_json::from_value(spec.clone())?,
            vec![],
        )
        .await?;
    let b = orch
        .create(owner, "create-b", serde_json::from_value(spec)?, vec![])
        .await?;
    let (target_digest, action_digest) = pw_authclient::pathway_read_digests("test", &a.id)?;
    let signer = Ed25519KeyPair::from_seed_unchecked(&[19; 32]).map_err(|_| "test signing key")?;
    let intent = pw_authclient::NativeActionRequest {
        target_digest,
        action_digest,
        context: "pathway.read".into(),
        kind: "cli".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: None,
        ttl_secs: 120,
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
    assert_eq!(challenge.session_id, session_id);
    let signature = hex::encode(
        signer
            .sign(&pw_authclient::Client::verify_native_signing_payload(
                &challenge, &intent,
            )?)
            .as_ref(),
    );
    let get = |id: &str, proof: Option<&str>| -> TestResult<_> {
        let mut req = request()?
            .uri(format!("/auth/v1/pathways/{id}"))
            .extension(native.clone());
        if let Some(sig) = proof {
            req = req
                .header("pathwarden-action-id", &challenge.id)
                .header("pathwarden-action-signature", sig);
        }
        Ok(req.body(axum::body::Body::empty())?)
    };
    assert_eq!(
        send(&state, get(&a.id, None)?).await?.0,
        StatusCode::FORBIDDEN
    );
    assert!(!send(&state, get(&a.id, Some(&signature))?)
        .await?
        .0
        .is_success());
    pw_adminops::actions::approve_provider(
        &state.backend,
        &challenge.id,
        &sso::FreshAuthentication {
            username: "alice".into(),
            subject_binding: subject.into(),
        },
        vec![],
    )
    .await?;
    assert!(!send(&state, get(&b.id, Some(&signature))?)
        .await?
        .0
        .is_success());
    let (first, second) = tokio::join!(
        send(&state, get(&a.id, Some(&signature))?),
        send(&state, get(&a.id, Some(&signature))?)
    );
    let responses = [first?, second?];
    assert_eq!(
        responses
            .iter()
            .filter(|(status, _)| status.is_success())
            .count(),
        1,
        "{responses:?}"
    );
    let (_, bytes) = required(
        responses.iter().find(|(status, _)| status.is_success()),
        "authorized read",
    )?;
    assert_eq!(
        serde_json::from_slice::<pw_pathways_svc::Pathway>(bytes)?.id,
        a.id
    );
    assert!(!send(&state, get(&a.id, Some(&signature))?)
        .await?
        .0
        .is_success());
    Ok(())
}

#[tokio::test]
async fn native_database_approval_releases_one_scoped_certificate() -> TestResult {
    let (state, ca, native, session) = native_fixture().await?;
    let admin = verified_cert(&ca, "admin", vec!["admin".into()], false, None).await?;
    let resource = serde_json::json!({
        "name": "payments", "enabled": true, "protocol": "postgre_sql",
        "relay_selector": { "named": "relay-a" },
        "upstream": { "host": "postgres.internal", "port": 5432 },
        "tls": { "server_name": "postgres.internal", "ca_bundle_ref": "payments-ca" },
        "identity_mapping": { "fixed": "reader" },
        "database_policy": { "exact": ["payments"] },
        "credential_provider": "payments-client-ca",
        "session_policy": { "max_ttl_secs": 60, "terminate_existing_on_security_change": true },
        "capture_policy": { "enabled": false, "max_statement_bytes": 4096 }
    });
    let mut create = post("/auth/v1/databases", resource)?;
    create.extensions_mut().insert(admin);
    assert_eq!(send(&state, create).await?.0, StatusCode::OK);
    let revision = pw_database::DatabaseResourceStore::new(state.backend.clone())
        .get("payments")
        .await?
        .revision;

    let signer = Ed25519KeyPair::from_seed_unchecked(&[29; 32]).map_err(|_| "database key")?;
    let operation_id = native_operation(native.source_binding(), "issue_database", "db-op");
    let target_digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&(
        "payments",
        "postgresql",
        session.as_str(),
        &revision,
        60_u64,
    ))?));
    let intent = pw_authclient::NativeActionRequest {
        target_digest,
        action_digest: hex::encode(sha2::Sha256::digest(b"database.connect")),
        context: "database".into(),
        kind: "database".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: Some(operation_id),
        ttl_secs: 120,
    };
    let mut start = post(
        "/auth/v1/actions/native/start",
        serde_json::to_value(&intent)?,
    )?;
    start.extensions_mut().insert(native.clone());
    start
        .headers_mut()
        .insert("idempotency-key", http::HeaderValue::from_static("db-op"));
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
        &sso::FreshAuthentication {
            username: "alice".into(),
            subject_binding: "work|alice".into(),
        },
        vec![],
    )
    .await?;
    let body = serde_json::json!({
        "resource": "payments",
        "session_id": session,
        "ttl_secs": 60,
        "challenge_id": challenge.id,
        "requester_signature": signature.as_ref(),
    });
    let mut changed = body.clone();
    changed["ttl_secs"] = 30.into();
    let mut attempt = post_with_key("/auth/v1/issue/database", "db-op", changed)?;
    attempt.extensions_mut().insert(native.clone());
    assert_eq!(send(&state, attempt).await?.0, StatusCode::FORBIDDEN);
    let mut issue = post("/auth/v1/issue/database", body.clone())?;
    issue
        .headers_mut()
        .insert("idempotency-key", http::HeaderValue::from_static("db-op"));
    issue.extensions_mut().insert(native.clone());
    let (status, bytes) = send(&state, issue).await?;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let issued: serde_json::Value = serde_json::from_slice(&bytes)?;
    let cert = pw_identity::parse_cert_der(&pw_ca::pem_to_der(
        issued["cert_pem"].as_str().ok_or("missing certificate")?,
    )?)?;
    assert!(cert
        .route_to_database
        .is_some_and(|r| r.matches("payments", "postgresql", &session)));
    let record = state
        .backend
        .get(&format!("/database_admissions/{session}"))
        .await?;
    let record: serde_json::Value = serde_json::from_slice(&record.value)?;
    assert_eq!(record["user"], "alice");
    assert_eq!(record["policy_revision"], revision);

    let mut replay = post("/auth/v1/issue/database", body)?;
    replay
        .headers_mut()
        .insert("idempotency-key", http::HeaderValue::from_static("db-op"));
    replay.extensions_mut().insert(native);
    assert_eq!(send(&state, replay).await?.0, StatusCode::FORBIDDEN);
    Ok(())
}

pub(super) fn native_operation(source: &str, action: &str, client_key: &str) -> String {
    fn scoped(parts: &[&str]) -> String {
        let mut hash = sha2::Sha256::new();
        for part in parts {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        format!("auth:{:x}", hash.finalize())
    }
    let operation = scoped(&["auth-operation-v1", "alice", action, client_key]);
    scoped(&["auth-credential-operation-v1", source, &operation])
}

#[tokio::test]
async fn native_ssh_approval_releases_only_one_matching_channel() -> TestResult {
    use pw_session::execution::{ssh_target_digest, SshChannelAction, SshChannelProof};
    use pw_session::guard::{SessionGuard, SessionRuntime};
    let (state, ca, native, session_id) = native_fixture().await?;
    let device = required(native.auth_context(), "device transport")?;
    let target = "pathway/fixture";
    let route = ca
        .issue_tls(TlsCertReq {
            operation_id: "ssh-route-fixture".into(),
            actor: "fixture".into(),
            username: device.identity().username.clone(),
            roles: device.identity().roles.clone(),
            traits: device.identity().traits.clone(),
            cluster: "test".into(),
            ttl: Duration::from_secs(120),
            expires: None,
            renewable: false,
            bot_name: None,
            pinned_ip: None,
            route_to_app: Some(pw_identity::RouteToApp {
                name: target.into(),
                session_id,
                target_port: 0,
                cluster: "test".into(),
            }),
            route_to_cluster: None,
            route_to_database: None,
            bot_instance: None,
            generation: None,
            host_binding: None,
            mfa_verified: false,
            checks: vec![],
        })
        .await?;
    let routed = verified_identity(&ca, &route.cert_pem, &route.key_pem).await?;
    let outer = required(routed.auth_context(), "routed transport")?;
    let policy = Arc::new(crate::ssh_policy::ChannelPolicy::new(&state));
    let signer = Ed25519KeyPair::from_seed_unchecked(&[23; 32]).map_err(|_| "SSH fixture key")?;
    let command = Some("id -u");
    let intent = pw_authclient::NativeActionRequest {
        target_digest: ssh_target_digest(target, "alice"),
        action_digest: SshChannelAction::new(command, None).action_digest,
        context: "ssh-exec".into(),
        kind: "ssh".into(),
        requester_key: hex::encode(signer.public_key().as_ref()),
        operation_id: None,
        ttl_secs: 120,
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
    let signature = hex::encode(
        signer
            .sign(&pw_authclient::Client::verify_native_signing_payload(
                &challenge, &intent,
            )?)
            .as_ref(),
    );
    pw_adminops::actions::approve_provider(
        &state.backend,
        &challenge.id,
        &sso::FreshAuthentication {
            username: "alice".into(),
            subject_binding: "work|alice".into(),
        },
        vec![],
    )
    .await?;
    let proof = SshChannelProof {
        id: challenge.id,
        signature,
    };
    let action = SshChannelAction::new(command, Some(proof.clone()));
    assert!(policy
        .forwarded(target, outer, None)?
        .authorize("alice", Some(&action))
        .await
        .is_err());
    assert!(policy
        .forwarded(target, outer, Some(outer))?
        .authorize("alice", Some(&action))
        .await
        .is_err());
    let runtime = SessionRuntime::new(state.backend.clone());
    let mut guard = SessionGuard::admit(
        &runtime,
        outer.clone(),
        state.locks.check_guarded("alice").await?,
        outer.expires_at(),
    )
    .await?;
    guard.with_ssh_channel_authorizer(policy.forwarded(target, outer, Some(device))?)?;
    let audit = guard.execution_audit()?;
    assert!(audit
        .ssh_channel_launch(
            "other-command",
            "alice",
            1000,
            1000,
            Some(SshChannelAction::new(Some("id"), Some(proof)))
        )
        .await
        .is_err());
    assert!(audit
        .ssh_channel_launch("other-login", "root", 0, 0, Some(action.clone()))
        .await
        .is_err());
    let (a, b) = tokio::join!(
        audit.ssh_channel_launch("first", "alice", 1000, 1000, Some(action.clone())),
        audit.ssh_channel_launch("second", "alice", 1000, 1000, Some(action))
    );
    assert_ne!(
        a.is_ok(),
        b.is_ok(),
        "one source launch must win: {a:?}, {b:?}"
    );
    guard.stop().await?;
    runtime.shutdown().await?;
    Ok(())
}

use super::*;
use pw_sso::{registry as sso, resource::SsoConnectorResource};
use ring::signature::{Ed25519KeyPair, KeyPair};

// The upstream callback is outside this test. Supply its authenticated result at the
// completed-login boundary; all session, certificate, connector and spend checks are real.
struct FixtureProvider;
#[async_trait::async_trait]
impl sso::ProviderFactory for FixtureProvider {
    async fn build(&self, _: &SsoConnectorResource, _: sso::ResolvedConnectorSecrets) -> pw_errs::Result<Arc<dyn sso::SsoProvider>> {
        Ok(Arc::new(Self))
    }
}
#[async_trait::async_trait]
impl sso::SsoProvider for FixtureProvider {
    async fn begin(&self, _: sso::BeginLogin) -> Result<sso::LoginStart, sso::ProviderError> {
        Err(sso::ProviderError { category: sso::ProviderErrorCategory::Protocol, message: "no upstream in this test".into() })
    }
    async fn complete(&self, _: sso::CallbackInput) -> Result<sso::Authentication, sso::ProviderError> {
        Err(sso::ProviderError { category: sso::ProviderErrorCategory::Protocol, message: "no upstream in this test".into() })
    }
    async fn diagnose(&self) -> sso::DiagnosticReport {
        sso::DiagnosticReport { connector: "work".into(), passed: false, category: Some(sso::ProviderErrorCategory::Protocol) }
    }
}

#[tokio::test]
async fn native_approval_releases_one_pathway_read() -> TestResult {
    let (state, ca) = build_with_pathway_read_policy(true).await?;
    let resource = serde_json::from_value(serde_json::json!({
        "schema_version":1,"revision":0,"name":"work","enabled":true,"kind":"oidc",
        "issuer":"https://work.test","client_id":"client","client_secret":"fixture-secret",
        "redirect_uri":"https://proxy/web/sso/work/callback","scopes":["openid","email"],
        "username_claim":"sub","groups_claim":"groups",
        "mappings":[{"claim":"groups","value":"users","roles":["pathway-user"]}]
    }))?;
    let roles = ["pathway-user".to_owned()].into_iter().collect();
    let installed = pw_adminops::sso::put_connector(&state.backend, &resource, &roles, &state.audit, "fixture", "install-work", vec![]).await?;
    state.providers.start_backend(state.backend.clone(), state.audit.clone(), vec![], roles,
        Arc::new(sso::SecretMapResolver::new([("fixture-secret".into(), "fixture-value".into())])?), Arc::new(FixtureProvider)).await?;
    let devices = pw_websession::device_login::DeviceLoginStore::new(state.backend.clone(), state.audit.clone())?;
    let key = rcgen::KeyPair::generate()?;
    let csr = rcgen::CertificateParams::default().serialize_request(&key)?.pem()?;
    let pending = devices.create_for_with_return_and_csr(Some("work".into()), Some(installed.revision), None, Some(csr)).await?;
    let id = pw_identity::Identity { username:"alice".into(), roles: vec!["pathway-user".into()], traits: Default::default(), mfa_verified:false };
    let browser = pw_test_support::anonymous_transport_context(None).await?;
    let subject = "work|alice";
    let flow = "pathway-headless-login";
    let provider = state.providers.provider_authority("work", installed.revision).await?;
    let login = pw_websession::CompletedLogin {
        identity: id, connector_id: "work".into(), connector_revision: Some(installed.revision),
        authentication_methods: vec!["oidc".into()], oidc_subject_binding: Some(subject.into()),
        saml_subject_binding: None, saml_logout: None, source_binding: browser.source_binding().into(),
        source_ip: None, credential_expires_at: SystemTime::now() + Duration::from_secs(3600),
        flow_id: flow.into(), checks: provider.checks.conditions().to_vec(),
        login_token_id: Some(pending.token_id.clone()),
    };
    let grant = state.web_sessions.complete_login(flow, login).await?;
    let (_, session) = state.web_sessions.issue(flow, &grant).await?;
    let delivery = devices.poll(&pending.token_id, &pending.poll_secret).await?;
    assert!(delivery.key_pem.is_none());
    let native = verified_identity(&ca, &required(delivery.cert_pem,"native certificate")?, &key.serialize_pem()).await?;
    let owner = required(native.auth_context(), "verified native identity")?;
    let orch = required(state.pathways.as_ref(),"Pathway orchestrator")?;
    let spec = serde_json::json!({"spec":{"backend":"mock","image":{"kernel_rootfs":{"kernel":"k","rootfs":"r"}},"vcpus":1,"mem_mib":256,"disk_mib":512,"network":"in_memory","egress":{"mode":"unrestricted","allowed":[]},"ttl_secs":600},"roles":[]});
    let a = orch.create(owner,"create-a",serde_json::from_value(spec.clone())?,vec![]).await?;
    let b = orch.create(owner,"create-b",serde_json::from_value(spec)?,vec![]).await?;
    let (target_digest, action_digest) = pw_authclient::pathway_read_digests("test", &a.id)?;
    let signer = Ed25519KeyPair::from_seed_unchecked(&[19;32]).map_err(|_| "test signing key")?;
    let intent = pw_authclient::NativeActionRequest { target_digest,action_digest,context:"pathway.read".into(),kind:"cli".into(),requester_key:hex::encode(signer.public_key().as_ref()),operation_id:None,ttl_secs:120 };
    let mut start = post("/auth/v1/actions/native/start", serde_json::to_value(&intent)?)?;
    start.extensions_mut().insert(native.clone());
    let (status, bytes) = send(&state, start).await?;
    assert_eq!(status, StatusCode::OK,"{}",String::from_utf8_lossy(&bytes));
    let challenge: pw_authclient::NativeActionStart = serde_json::from_slice(&bytes)?;
    assert_eq!(challenge.session_id, session.id);
    let signature = hex::encode(signer.sign(&pw_authclient::Client::verify_native_signing_payload(&challenge, &intent)?).as_ref());
    let get = |id: &str, proof: Option<&str>| -> TestResult<_> {
        let mut req = request()?.uri(format!("/auth/v1/pathways/{id}")).extension(native.clone());
        if let Some(sig) = proof { req = req.header("pathwarden-action-id", &challenge.id).header("pathwarden-action-signature", sig); }
        Ok(req.body(axum::body::Body::empty())?)
    };
    assert_eq!(send(&state,get(&a.id,None)?).await?.0, StatusCode::FORBIDDEN);
    assert!(!send(&state,get(&a.id,Some(&signature))?).await?.0.is_success());
    pw_adminops::actions::approve_provider(&state.backend, &challenge.id, &sso::FreshAuthentication {username:"alice".into(), subject_binding:subject.into()}, vec![]).await?;
    assert!(!send(&state,get(&b.id,Some(&signature))?).await?.0.is_success());
    let (first,second) = tokio::join!(send(&state,get(&a.id,Some(&signature))?),send(&state,get(&a.id,Some(&signature))?));
    let responses = [first?,second?];
    assert_eq!(responses.iter().filter(|(status,_)| status.is_success()).count(),1,"{responses:?}");
    let (_,bytes) = required(responses.iter().find(|(status,_)| status.is_success()),"authorized read")?;
    assert_eq!(serde_json::from_slice::<pw_pathways_svc::Pathway>(bytes)?.id,a.id);
    assert!(!send(&state,get(&a.id,Some(&signature))?).await?.0.is_success());
    Ok(())
}

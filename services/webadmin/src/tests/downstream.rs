use super::*;
use crate::downstream::Installations;
use opensaml::{
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequestSigningPolicy, CertificatePem, Credentials,
    EntityId, IdpDescriptor, MetadataTrustPolicy, PrivateKeyPem, Saml, SpConfig,
    SpValidationPolicy, StartSso,
};
use pw_adminops::actions;
use serde_json::{json, Value};

async fn text(r: http::Response<Body>) -> TestResult<String> {
    Ok(String::from_utf8(
        axum::body::to_bytes(r.into_body(), 262144).await?.to_vec(),
    )?)
}
async fn approve(web: &crate::WebState, id: &str) -> TestResult {
    // Deterministic verified-provider boundary. Neither the HTTP client nor the
    // issuance endpoint can supply these fields as proof.
    let p = actions::pending(&web.backend, id).await?;
    actions::approve_provider(
        &web.backend,
        id,
        &pw_sso::registry::FreshAuthentication {
            username: p.principal,
            subject_binding: p.subject_binding,
        },
        vec![],
    )
    .await?;
    Ok(())
}
async fn post(
    app: &axum::Router,
    jar: &str,
    nonce: &str,
    csrf: &str,
    path: &str,
    input: Value,
    approval: Option<&str>,
) -> TestResult<http::Response<Body>> {
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header("cookie", jar)
        .header("x-csrf-token", csrf)
        .header("content-type", "application/json");
    if let Some(id) = approval {
        b = b.header("x-approval-id", id)
    }
    Ok(app
        .clone()
        .oneshot(request_with_transport(b, Body::from(input.to_string()), nonce).await?)
        .await?)
}
#[tokio::test]
async fn downstream_portal_spends_fresh_action_once_and_fences_disabled_replicas() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (key, cert) = saml::keypair(dir.path(), "idp")?;
    let (next, next_cert) = saml::keypair(dir.path(), "next")?;
    let (spkey, spcert) = saml::keypair(dir.path(), "peer")?;
    let mut policy = SpValidationPolicy::recommended();
    policy.authn_requests = AuthnRequestSigningPolicy::Sign;
    policy.assertions = AssertionSignaturePolicy::RequireSigned;
    let entity = "https://peer.example/metadata";
    let acs = "https://peer.example/acs";
    let issuer = "https://issuer.example/app";
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(entity)?)
            .acs_endpoint(AcsEndpoint::post(acs)?)
            .credentials(Credentials {
                signing_key: Some(PrivateKeyPem::new(&spkey)),
                signing_certificate: Some(CertificatePem::new(&spcert)),
                ..Default::default()
            })
            .validation(policy)
            .build()?,
    )?;
    let mut provider = json!({"entity_id":entity,"idp_entity_id":issuer,"start_url":"https://peer.example/login","idp_redirect_url":"https://issuer.example/web/saml/t/app/sso","acs":acs,"metadata_xml":sp.metadata_xml(),"metadata_pin":"","outbound_key_env":"PATHWARD_IDP_SIGN","outbound_certificate":cert,"subject_secret_env":"PATHWARD_IDP_SUBJECT","connector":"default","allowed_roles":["admin"],"allowed_traits":[]});
    let install = |revision: u64, provider: Value, signer: &str| -> TestResult<Installations> {
        let file = json!([{"cluster":"test-cluster","tenant":"t","id":"app","revision":revision,"enabled":!provider.is_null(),"provider":provider}]);
        Ok(Installations::parse_with(
            &serde_json::to_vec(&file)?,
            "test-cluster",
            |name| match name {
                "PATHWARD_IDP_SIGN" => Some(signer.to_string()),
                "PATHWARD_IDP_SUBJECT" => Some("synthetic-012345678901234567890123456789".into()),
                _ => None,
            },
        )?)
    };
    let backend = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let (admin, sessions) = state_inner_with(
        backend,
        audit,
        None,
        true,
        None,
        false,
        ConnectorSource::Trusted(reqwest::Url::parse("https://trusted.example/logout")?),
    )
    .await?;
    let web = portal_state(&admin, &sessions, install(1, provider.clone(), &key)?)?;
    web.downstream.install(&web).await?;
    let app = crate::web_app(web.clone(), None);
    let metadata = "/web/saml/t/app/metadata";
    let r = send(&app, "GET", metadata, None, None).await?;
    assert_eq!(r.status(), StatusCode::OK);
    let idp = IdpDescriptor::from_metadata_xml_for(
        EntityId::try_new(issuer)?,
        &text(r).await?,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let started = sp.start_sso(&idp, StartSso::redirect())?;
    let url = reqwest::Url::parse(started.outbound.redirect_url()?)?;
    let query = url.query().ok_or("signed query")?;
    let path = format!("/web/saml/t/app/sso?{query}");
    assert_eq!(
        send(&app, "GET", &path, None, None).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let local = send(
        &app,
        "POST",
        "/web/auth/login",
        None,
        Some(&creds("root", "pw")),
    )
    .await?;
    assert_eq!(
        send(&app, "GET", &path, Some(&cookie_header(&local)?), None)
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );
    let login = send(&app, "GET", "/web/sso/default/login", None, None).await?;
    let flow = cookie_header(&login)?;
    let loc = reqwest::Url::parse(login.headers()[http::header::LOCATION].to_str()?)?;
    let state = loc
        .query_pairs()
        .find(|(k, _)| k == "state")
        .ok_or("login state")?
        .1;
    let prefix = format!("__Host-pathward_flow_{state}=");
    let nonce = flow
        .split("; ")
        .find_map(|c| c.strip_prefix(&prefix))
        .ok_or("flow cookie")?;
    let callback = send_query(
        &app,
        &format!("/web/sso/default/callback?state={state}&code=trusted-code"),
        &flow,
        nonce,
    )
    .await?;
    assert_eq!(callback.status(), StatusCode::FOUND);
    let cookies = cookie_header(&callback)?;
    let session = send(&app, "GET", "/web/api/session", Some(&cookies), None).await?;
    let csrf_cookie = cookie_header(&session)?;
    let csrf = csrf_cookie.strip_prefix("csrf=").ok_or("CSRF cookie")?;
    let jar = format!("{cookies}; {csrf_cookie}");
    let launch = "/web/api/saml/apps/t/app/launch";
    let issue = "/web/api/saml/apps/t/app/issue";
    let r = post(&app, &jar, nonce, csrf, launch, json!({}), None).await?;
    let state = r.status();
    let body = text(r).await?;
    assert_eq!(state, StatusCode::OK, "{body}");
    let challenge: Value = serde_json::from_str(&body)?;
    let id = challenge["challenge"].as_str().ok_or("launch challenge")?;
    approve(&web, id).await?;
    let r = post(&app, &jar, nonce, csrf, launch, json!({}), Some(id)).await?;
    assert_eq!(
        serde_json::from_str::<Value>(&text(r).await?)?["url"],
        "https://peer.example/login"
    );
    let challenge = || async {
        let r = send(&app, "GET", &path, Some(&jar), None).await?;
        let status = r.status();
        let page = text(r).await?;
        assert_eq!(status, StatusCode::OK, "{page}");
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
            page.split_once("data-challenge=\"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .ok_or("issue challenge")?
                .0
                .to_owned(),
        )
    };
    let id = challenge().await?;
    let payload = json!({"query":query,"id":id});
    assert!(!post(&app, &jar, nonce, csrf, issue, payload.clone(), None)
        .await?
        .status()
        .is_success());
    approve(&web, &id).await?;
    let r = post(&app, &jar, nonce, csrf, issue, payload, None).await?;
    let status = r.status();
    let body = text(r).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let released: Value = serde_json::from_str(&body)?;
    assert_eq!(released["destination"], acs);
    assert!(released["saml_response"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let second = challenge().await?;
    approve(&web, &second).await?;
    assert!(!post(
        &app,
        &jar,
        nonce,
        csrf,
        issue,
        json!({"query":query,"id":second}),
        None
    )
    .await?
    .status()
    .is_success());
    let mut switched = provider.clone();
    switched["outbound_certificate"] = json!(next_cert);
    switched["overlap_certificate"] = json!(cert);
    assert!(install(2, switched.clone(), &next)?
        .install(&web)
        .await
        .is_err());
    provider["overlap_certificate"] = json!(next_cert);
    install(2, provider, &key)?.install(&web).await?;
    install(3, switched.clone(), &next)?.install(&web).await?;
    switched["overlap_certificate"] = Value::Null;
    assert!(install(4, switched, &next)?.install(&web).await.is_err());
    install(4, Value::Null, "")?.install(&web).await?;
    assert!(!send(&app, "GET", metadata, None, None)
        .await?
        .status()
        .is_success());
    assert!(!send(&app, "GET", &path, Some(&jar), None)
        .await?
        .status()
        .is_success());
    assert!(web.downstream.install(&web).await.is_err());
    Ok(())
}

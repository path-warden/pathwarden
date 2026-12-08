//! SAML HTTP acceptance: the IdP issues one form for one SP request. Both
//! deliveries stay inside the test routers; only public metadata uses loopback.
use super::{
    cookie_header, send, send_form, state_inner_with, web_router, ConnectorSource,
    FIXTURE_BROWSER_NONCE,
};
use axum::{routing::get, Router};
use http::{header, StatusCode};
use opensaml::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes, AuthnRequest,
    BrowserInput, CertificatePem, Credentials, EntityId, IdpConfig, MetadataTrustPolicy, NameId,
    NameIdFormat, PrivateKeyPem, ReplayPolicy, RespondSso, Saml, SamlValidationContext, SpConfig,
    SpDescriptor, SpValidationPolicy, SsoEndpoint, Subject,
};
use pw_audit::BackendLog;
use pw_backend::MemoryBackend;
use pw_test_support::TestResult;
use std::{path::Path, process::Command, sync::Arc, time::SystemTime};

pub(super) const ISSUER: &str = "https://idp.test";
pub(super) const AUDIENCE: &str = "https://sp.test/saml";
pub(super) const ACS: &str = "https://sp.test/web/sso/saml/callback";
const CALLBACK: &str = "/web/sso/saml/callback";

pub(crate) fn keypair(dir: &Path, name: &str) -> TestResult<(String, String)> {
    let key = dir.join(format!("{name}.key"));
    let cert = dir.join(format!("{name}.crt"));
    let output = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            &format!("/CN={name}"),
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "openssl certificate generation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok((
        std::fs::read_to_string(key)?,
        std::fs::read_to_string(cert)?,
    ))
}

#[tokio::test]
async fn signed_saml_callback_grants_only_the_first_delivery() -> TestResult {
    exercise_signed_callback(false, false).await
}
#[tokio::test]
async fn signed_saml_group_change_rejects_unmapped_fresh_login_for_same_subject() -> TestResult {
    exercise_signed_callback(false, true).await
}
#[tokio::test]
async fn workforce_signed_saml_cookie_loses_resource_access_on_list_removal() -> TestResult {
    exercise_signed_callback(true, false).await
}

async fn exercise_signed_callback(workforce: bool, stable_subject: bool) -> TestResult {
    let dir = tempfile::tempdir()?;
    let (key, cert) = keypair(dir.path(), "idp")?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new(ISSUER)?)
            .sso_endpoint(SsoEndpoint::redirect("https://idp.test/login")?)
            .credentials(Credentials {
                signing_key: Some(PrivateKeyPem::new(&key)),
                signing_certificate: Some(CertificatePem::new(&cert)),
                ..Default::default()
            })
            .build()?,
    )?;
    let metadata =
        idp.metadata_xml()
            .replacen("<EntityDescriptor ", "<EntityDescriptor ID=\"_idp\" ", 1);
    let signed = opensaml::crypto::construct_saml_signature(
        &metadata,
        true,
        &opensaml::crypto::keys::load_private_key(&key, None)?,
        &cert,
        opensaml::constants::signature_algorithm::RSA_SHA256,
        &[],
        Some(&opensaml::entity::SignatureConfig {
            prefix: "ds".into(),
            reference: Some("/*[local-name(.)='EntityDescriptor']".into()),
            action: opensaml::entity::SignatureAction::Prepend,
        }),
    )?;
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let metadata_url = format!("http://{}/metadata", listener.local_addr()?);
    let metadata_app = Router::new().route("/metadata", get(move || async move { signed }));
    let metadata_server = tokio::spawn(async move { axum::serve(listener, metadata_app).await });
    let backend = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let state = state_inner_with(
        backend,
        audit,
        None,
        true,
        None,
        false,
        ConnectorSource::Saml {
            metadata_url,
            pin: cert,
            stable_subject: workforce || stable_subject,
        },
    )
    .await;
    metadata_server.abort();
    let (state, sessions) = state?;
    use pw_adminops::workforce::{Change,Enrollment,Group,List,Mode,Scope,Store,User};
    let store=Store::new(state.backend.clone(),state.audit.clone());
    let scope=Scope{cluster:state.cluster.clone(),tenant:"fixture".into(),integration:"provision".into()};
    if workforce {
        let enrolled=store.enroll(&Enrollment{scope:scope.clone(),connector:"saml".into(),issuer:ISSUER.into(),mode:Mode::Scim,lists:vec![List{id:"readers".into(),title:"Read Only".into(),roles:vec!["viewer".into()]}]},"fixture").await?;
        let users=store.change(&scope,enrolled.revision,Change::PutUser(User{id:"u1".into(),external_id:"saml-object-1".into(),user_name:"upstream-label".into(),active:true}),"fixture").await?;
        store.change(&scope,users.revision,Change::PutGroup(Group{id:"g1".into(),external_id:None,display_name:"  read   ONLY ".into(),members:vec!["u1".into()]}),"fixture").await?;
    }
    let a = web_router(state.clone(), &sessions)?;
    let b = web_router(state, &sessions)?;

    let begin = send(&a, "GET", "/web/sso/saml/login", None, None).await?;
    assert_eq!(begin.status(), StatusCode::FOUND);
    let initiating_cookies = cookie_header(&begin)?;
    let redirect = reqwest::Url::parse(
        begin
            .headers()
            .get(header::LOCATION)
            .ok_or("missing IdP redirect")?
            .to_str()?,
    )?;
    let mut policy = SpValidationPolicy::recommended();
    policy.assertions = AssertionSignaturePolicy::RequireSigned;
    let sp = Saml::sp(
        SpConfig::builder(EntityId::try_new(AUDIENCE)?)
            .acs_endpoint(AcsEndpoint::post(ACS)?)
            .name_id_format(NameIdFormat::EmailAddress)
            .validation(policy)
            .build()?,
    )?;
    let peer = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(AUDIENCE)?,
        sp.metadata_xml(),
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let request = idp.receive_sso(
        &peer,
        BrowserInput::<AuthnRequest>::redirect(redirect.query().ok_or("missing AuthnRequest")?),
        SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
    )?;
    let reply = idp.respond_sso(
        &peer,
        &request,
        Subject::new(
            NameId::new("operator@example.test", Some(NameIdFormat::EmailAddress)),
            vec![],
        ),
        RespondSso::post()
            .apply_web_browser_sso_generation_rules()
            .attributes(Attributes::new(vec![Attribute::new(
                "groups",
                None,
                vec![AttributeValue::new("operators")],
            ),Attribute::new("subjectId",None,vec![AttributeValue::new("saml-object-1")])])),
    )?;
    let form = reply.post_form()?;
    // A signed form without a referring login transaction must neither issue a
    // session nor get a browser continuation, even while a valid login is pending.
    let mut uncorrelated = reqwest::Url::parse(ACS)?;
    uncorrelated.query_pairs_mut().extend_pairs(
        form.fields().iter().filter(|f| f.name() != "RelayState").map(|f| (f.name(), f.value())),
    );
    let rejected = send_form(
        &b, CALLBACK, "", FIXTURE_BROWSER_NONCE,
        uncorrelated.query().ok_or("missing signed response")?,
    ).await?;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert!(!rejected.headers().contains_key(header::SET_COOKIE));
    assert!(!rejected.headers().contains_key(header::LOCATION));
    let body = axum::body::to_bytes(rejected.into_body(), 8192).await?;
    assert!(!std::str::from_utf8(&body)?.contains("/landing?handle="));
    let mut encoded = reqwest::Url::parse(ACS)?;
    encoded
        .query_pairs_mut()
        .extend_pairs(form.fields().iter().map(|f| (f.name(), f.value())));
    let body = encoded.query().ok_or("missing signed form")?;

    // No same-site browser cookies on either cross-site POST. The first result
    // must still be redeemable by its initiating browser after the duplicate.
    let first = send_form(&b, CALLBACK, "", FIXTURE_BROWSER_NONCE, body).await?;
    assert_eq!(first.status(), StatusCode::OK);
    assert!(!first.headers().contains_key(header::SET_COOKIE));
    let duplicate = send_form(&a, CALLBACK, "", FIXTURE_BROWSER_NONCE, body).await?;
    assert_eq!(duplicate.status(), StatusCode::FORBIDDEN);
    assert!(!duplicate.headers().contains_key(header::LOCATION));
    assert!(!duplicate.headers().contains_key(header::SET_COOKIE));
    let denied = axum::body::to_bytes(duplicate.into_body(), 8192).await?;
    assert!(!std::str::from_utf8(&denied)?.contains("/landing?handle="));
    let document = axum::body::to_bytes(first.into_body(), 8192).await?;
    let landing = std::str::from_utf8(&document)?
        .split_once("href=\"")
        .and_then(|(_, tail)| tail.split_once('"'))
        .map(|(url, _)| url)
        .ok_or("missing browser continuation")?;
    let issued = send(&a, "GET", landing, Some(&initiating_cookies), None).await?;
    assert_eq!(issued.status(), StatusCode::FOUND);
    let cookies = cookie_header(&issued)?;
    let session_path=if workforce{"/web/api/session"}else{"/admin/v1/session"};
    let who = send(&b, "GET", session_path, Some(&cookies), None).await?;
    assert_eq!(who.status(), StatusCode::OK);
    let identity: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(who.into_body(), 8192).await?)?;
    if !workforce {
        assert_eq!(identity["roles"], serde_json::json!(["admin"]));
    }
    if workforce {
        assert!(identity["username"].as_str().is_some_and(|s|s.starts_with("workforce:")));
        assert_eq!(identity["roles"],serde_json::json!(["viewer"]));
        let denied_admin=send(&b,"GET","/admin/v1/federated-aliases",Some(&cookies),None).await?;
        assert_eq!(denied_admin.status(),StatusCode::FORBIDDEN);
    }
    if workforce {
        let revision = store.snapshot(&scope).await?.revision;
        store.change(&scope, revision, Change::DeleteGroup("g1".into()), "fixture").await?;
        let denied = send(&b, "GET", session_path, Some(&cookies), None).await?;
        assert!(!denied.status().is_success(), "removed member retained resource access");
        return Ok(());
    }
    if !workforce && stable_subject {
        // A second signed assertion for the same immutable subjectId must be
        // evaluated as a new login. Removing the mapped group changes the
        // effective role; the first browser session is not reused.
        let begin = send(&a, "GET", "/web/sso/saml/login", None, None).await?;
        assert_eq!(begin.status(), StatusCode::FOUND);
        let redirect = reqwest::Url::parse(begin.headers()[header::LOCATION].to_str()?)?;
        let request = idp.receive_sso(
            &peer,
            BrowserInput::<AuthnRequest>::redirect(redirect.query().ok_or("missing request")?),
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
        )?;
        let reply = idp.respond_sso(
            &peer,
            &request,
            Subject::new(
                NameId::new("operator@example.test", Some(NameIdFormat::EmailAddress)),
                vec![],
            ),
            RespondSso::post().apply_web_browser_sso_generation_rules().attributes(
                Attributes::new(vec![
                    Attribute::new(
                        "groups",
                        None,
                        vec![AttributeValue::new("unmapped")],
                    ),
                    Attribute::new(
                        "subjectId",
                        None,
                        vec![AttributeValue::new("saml-object-1")],
                    ),
                ]),
            ),
        )?;
        let form = reply.post_form()?;
        let mut encoded = reqwest::Url::parse(ACS)?;
        encoded.query_pairs_mut().extend_pairs(form.fields().iter().map(|f| (f.name(), f.value())));
        let callback = send_form(
            &b,
            CALLBACK,
            "",
            FIXTURE_BROWSER_NONCE,
            encoded.query().ok_or("missing signed response")?,
        )
        .await?;
        assert_eq!(callback.status(), StatusCode::FORBIDDEN);
        assert!(!callback.headers().contains_key(header::SET_COOKIE));
        let denied = axum::body::to_bytes(callback.into_body(), 8192).await?;
        assert!(!std::str::from_utf8(&denied)?.contains("/landing?handle="));
    }
    let inventory = send(&b, "GET", "/admin/v1/federated-aliases", Some(&cookies), None).await?;
    assert_eq!(inventory.status(), StatusCode::OK);
    let aliases: Vec<pw_webuser::FederatedAlias> =
        serde_json::from_slice(&axum::body::to_bytes(inventory.into_body(), 8192).await?)?;
    let binding = aliases.first().ok_or("missing accepted alias")?;
    assert_eq!(binding.alias, "operator@example.test");
    assert_eq!(binding.alias_only, !stable_subject);
    assert_eq!(identity["username"], binding.principal);
    assert_ne!(identity["username"], binding.alias);
    Ok(())
}

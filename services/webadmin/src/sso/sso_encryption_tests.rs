use super::SamlConnector;
use opensaml::{
    AcsEndpoint, AssertionSignaturePolicy, Attribute, AttributeValue, Attributes,
    AuthnContextReference, AuthnRequest, BrowserInput, CertificatePem, Credentials, EntityId,
    ForceAuthn, IdpConfig, IdpDescriptor, MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem,
    ReplayPolicy, RespondSso, Saml, SamlValidationContext, SpConfig, SpDescriptor,
    SpValidationPolicy, SsoEndpoint, Subject, XmlEncryptionPolicy, XmlPolicy,
};
use pw_sso::registry::{BeginLogin, CallbackInput, ProviderErrorCategory, SsoProvider};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

use crate::tests::saml::keypair;

const CLASS: &str = "urn:test:workforce";
const OTHER: &str = "urn:test:other";

#[test]
fn metadata_pins_require_current_validity_and_support_overlapping_rotation(
) -> pw_test_support::TestResult {
    let dir = tempdir()?;
    let (_, current) = keypair(dir.path(), "current")?;
    let (_, next) = keypair(dir.path(), "next")?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(next.as_bytes()).map_err(|_| "invalid fixture PEM")?;
    let cert = pem.parse_x509()?;
    let start = cert.validity().not_before.timestamp();
    let end = cert.validity().not_after.timestamp();
    assert!(super::valid_saml_pins_at([next.clone()].into_iter(), start - 1).is_err());
    assert!(super::valid_saml_pins_at([next.clone()].into_iter(), end).is_err());
    assert_eq!(
        super::valid_saml_pins_at([current, next.clone()].into_iter(), start)?
            .0
            .len(),
        2
    );
    assert_eq!(
        super::valid_saml_pins_at([next].into_iter(), start)?
            .1
            .not_after_unix,
        u64::try_from(end).ok()
    );
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Response {
    Approved,
    Plaintext,
    UnsignedAssertion,
    WrongClass,
    MissingStatement,
    PredatesLogin,
}

#[tokio::test]
async fn saml_encrypted_login_requires_signed_fresh_matching_statement() -> pw_test_support::TestResult {
    let dir = tempdir()?;
    let (idp_key, idp_cert) = keypair(dir.path(), "idp")?;
    let (sp_key, sp_cert) = keypair(dir.path(), "sp")?;
    let encrypted = || XmlPolicy {
        encryption: XmlEncryptionPolicy::encrypt_assertions(),
        ..Default::default()
    };
    let entity = || EntityId::try_new("https://sp.test/saml");
    let acs = || AcsEndpoint::post("https://sp.test/acs");
    for case in [
        Response::Approved,
        Response::Plaintext,
        Response::UnsignedAssertion,
        Response::WrongClass,
        Response::MissingStatement,
        Response::PredatesLogin,
    ] {
        let credentials = Credentials {
            signing_key: Some(PrivateKeyPem::new(&idp_key)),
            signing_certificate: Some(CertificatePem::new(&idp_cert)),
            ..Default::default()
        };
        let idp = Saml::idp(
            IdpConfig::builder(EntityId::try_new("https://idp.test")?)
                .sso_endpoint(SsoEndpoint::redirect("https://idp.test/login")?)
                .slo_endpoint(opensaml::SloEndpoint::redirect("https://idp.test/logout")?)
                .credentials(credentials)
                .xml(if matches!(case, Response::Plaintext) {
                    XmlPolicy::default()
                } else {
                    encrypted()
                })
                .build()?,
        )?;
        let credentials = Credentials {
            signing_key: Some(PrivateKeyPem::new(&sp_key)),
            signing_certificate: Some(CertificatePem::new(&sp_cert)),
            decryption_key: Some(PrivateKeyPem::new(&sp_key)),
            encryption_certificate: Some(CertificatePem::new(&sp_cert)),
            ..Default::default()
        };
        let mut policy = SpValidationPolicy::recommended();
        policy.assertions = AssertionSignaturePolicy::RequireSigned;
        let config = SpConfig::builder(entity()?)
            .acs_endpoint(acs()?)
            .slo_endpoint(opensaml::SloEndpoint::redirect("https://sp.test/saml/logout")?)
            .name_id_format(NameIdFormat::EmailAddress)
            .credentials(credentials)
            .validation(policy)
            .xml(encrypted())
            .build()?;
        let sp = Saml::sp(config)?;
        // The issuance descriptor controls what the IdP signs. It must not
        // weaken the accepting SP's independently configured policy.
        let unsigned_metadata;
        let metadata = if matches!(case, Response::UnsignedAssertion) {
            unsigned_metadata = sp.metadata_xml().replace(
                "WantAssertionsSigned=\"true\"",
                "WantAssertionsSigned=\"false\"",
            );
            assert_ne!(unsigned_metadata, sp.metadata_xml());
            &unsigned_metadata
        } else {
            sp.metadata_xml()
        };
        let peer = SpDescriptor::from_metadata_xml_for(
            entity()?,
            metadata,
            MetadataTrustPolicy::UnsignedForCompatibility,
        )?;
        // For the two unsolicited-class cases let the test IdP issue an
        // otherwise valid response. Apply the required class at the callback
        // independently of this IdP's own exact-request enforcement.
        let challenge = !matches!(case, Response::WrongClass | Response::MissingStatement);
        let mut connector = SamlConnector {
            name: "saml".into(),
            directory: None,
            issuer: "https://idp.test".into(),
            request_binding: opensaml::SsoRequestBinding::Redirect,
            single_logout: true,
            authn_context_comparison: opensaml::AuthnContextComparison::Exact,
            stable_subject_attribute: None,
            trusted_username_attribute: None,
            verified_email_attribute: None,
            allow_verified_email: false,
            cap_by_evidence_expiry: true,
            trait_allowlist: Default::default(),
            sp,
            idp: IdpDescriptor::from_metadata_xml_for(
                EntityId::try_new("https://idp.test")?,
                idp.metadata_xml(),
                MetadataTrustPolicy::UnsignedForCompatibility,
            )?,
            required_authn_context: if challenge {
                vec![CLASS.into()]
            } else {
                vec![]
            },
            username_attribute: None,
            require_signed_assertions: true,
            login_rules: None,
            trust_expiry: pw_sso::registry::TrustExpiry {
                not_before_unix: None,
                not_after_unix: None,
                signing_key_expires_at_unix: None,
            },
            mappings: vec![pw_sso::ClaimMapping {
                claim: "group".into(),
                value: "operators".into(),
                roles: vec!["reader".into()],
            }],
        };
        let initiated = SystemTime::now();
        let start = connector
            .begin(BeginLogin {
                state: "state".into(),
                nonce: String::new(),
                pkce_verifier: String::new(),
                return_to: None,
            })
            .await
            .map_err(|err| err.message)?;
        let mut pending = start.saml_request.ok_or("missing request state")?;
        pending.created_at_unix = Some(initiated.duration_since(UNIX_EPOCH)?.as_secs());
        let request = idp.receive_sso(
            &peer,
            BrowserInput::<AuthnRequest>::redirect(start.redirect.query().ok_or("missing query")?),
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
        )?;
        assert_eq!(request.message().id().as_str(), pending.in_response_to);
        if challenge {
            assert_eq!(request.message().force_authn(), Some(ForceAuthn::Required));
            let context = request
                .message()
                .requested_authn_context()
                .ok_or("missing requested class")?;
            assert_eq!(
                context.comparison(),
                opensaml::AuthnContextComparison::Exact
            );
            assert_eq!(context.references()[0].uri(), CLASS);
        } else {
            connector.required_authn_context.push(CLASS.into());
        }
        let mut opts = RespondSso::post()
            .sign_response()
            .attributes(Attributes::new(vec![
                Attribute::new("group", None, vec![AttributeValue::new("operators")]),
                Attribute::new("uid", None, vec![AttributeValue::new("00u-workforce-alice")]),
            ]));
        if !matches!(case, Response::MissingStatement) {
            opts = opts.apply_web_browser_sso_generation_rules().authn_context(
                AuthnContextReference::class(if matches!(case, Response::WrongClass) {
                    OTHER
                } else {
                    CLASS
                })?,
            );
        }
        if matches!(case, Response::PredatesLogin) {
            opts = opts.authn_instant(initiated - Duration::from_secs(10));
        }
        let reply = idp.respond_sso(
            &peer,
            &request,
            Subject::new(
                NameId::new("alice@example.com", Some(NameIdFormat::EmailAddress)),
                vec![],
            ),
            opts,
        )?;
        let result = connector
            .complete(CallbackInput {
                state: "state".into(),
                code: Some(
                    reply
                        .post_form()?
                        .value("SAMLResponse")
                        .ok_or("missing response")?
                        .to_owned(),
                ),
                error: None,
                expected_nonce: None,
                pkce_verifier: None,
                redirect_uri: None,
                saml_request: Some(pending),
            })
            .await;
        match case {
            Response::Approved => {
                let auth = result.map_err(|err| err.message)?;
                assert_eq!(auth.username, "alice@example.com");
                assert_eq!(
                    auth.auth_context.workforce_upstream_id.as_deref(),
                    Some("00u-workforce-alice"),
                );
                assert_eq!(auth.roles, ["reader"]);
                assert_eq!(auth.auth_context.methods, ["saml"]);
                let subject = auth.auth_context.saml_logout.ok_or("missing signed logout subject")?;
                let index = subject.session_index.clone();
                let logout = connector.begin_logout(pw_sso::registry::LogoutRequest {
                    state: "logout-state".into(),
                    post_logout_redirect_uri: None,
                    client_id: None,
                    saml: Some(subject),
                }).map_err(|e| e.message)?.ok_or("logout disabled")?;
                let received = idp.receive_slo(
                    &peer,
                    BrowserInput::<opensaml::LogoutRequest>::redirect(
                        logout.redirect.query().ok_or("missing logout request")?
                    ),
                    SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
                )?;
                assert_eq!(received.message().session_indexes().first().map(|i| i.as_str()), Some(index.as_str()));
                let response = idp.respond_slo(&peer, &received, opensaml::RespondSlo::redirect())?;
                let url = reqwest::Url::parse(response.redirect_url()?)?;
                let query = url.query().ok_or("missing logout response")?;
                let pending = logout.saml.ok_or("missing logout correlation")?;
                let unsigned = query.split('&').filter(|p| !p.starts_with("Signature=")).collect::<Vec<_>>().join("&");
                assert!(connector.finish_saml_logout(pending.clone(), "logout-state".into(), unsigned).is_err());
                assert!(connector.finish_saml_logout(pending.clone(), "different-state".into(), query.into()).is_err());
                connector.finish_saml_logout(pending, "logout-state".into(), query.into())?;
            }
            _ => {
                let error = result.err().ok_or_else(|| format!("accepted {case:?}"))?;
                assert_eq!(error.category, ProviderErrorCategory::Protocol, "{case:?}");
                if matches!(
                    case,
                    Response::WrongClass | Response::MissingStatement | Response::PredatesLogin
                ) {
                    assert_eq!(
                        error.message, "SAML authentication context proof was unavailable",
                        "{case:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

async fn production_saml_login(
    resource: pw_sso::resource::SsoConnectorResource,
    secrets: [(&str, String); 5],
) -> pw_test_support::TestResult<pw_sso::registry::LoginStart> {
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;

    let backend = MemoryBackend::new();
    let audit = Arc::new(BackendLog::new(backend.clone()));
    let resolver = pw_sso::registry::SecretMapResolver::new(
        secrets.into_iter().map(|(name, value)| (name.to_owned(), value)),
    )?;
    let registry = pw_sso::registry::ProviderRegistry::new();
    registry
        .start_backend(
            backend,
            audit,
            vec![resource.clone()],
            BTreeSet::from(["member".into()]),
            Arc::new(resolver),
            Arc::new(crate::OidcProviderFactory),
        )
        .await?;
    registry.wait_ready().await?;
    let authority = registry.provider_authority(&resource.name, resource.revision).await?;
    Ok(authority
        .provider
        .begin(BeginLogin {
            state: "rollover-state".into(),
            nonce: String::new(),
            pkce_verifier: String::new(),
            return_to: None,
        })
        .await
        .map_err(|error| error.message)?)
}

fn signed_idp_metadata(
    idp: &Saml<opensaml::Idp>,
    key: &str,
    cert: &str,
) -> pw_test_support::TestResult<String> {
    let metadata = idp
        .metadata_xml()
        .replacen("<EntityDescriptor ", "<EntityDescriptor ID=\"_idp\" ", 1);
    Ok(opensaml::crypto::construct_saml_signature(
        &metadata,
        true,
        &opensaml::crypto::keys::load_private_key(key, None)?,
        cert,
        opensaml::constants::signature_algorithm::RSA_SHA256,
        &[],
        Some(&opensaml::entity::SignatureConfig {
            prefix: "ds".into(),
            reference: Some("/*[local-name(.)='EntityDescriptor']".into()),
            action: opensaml::entity::SignatureAction::Prepend,
        }),
    )?)
}

#[tokio::test]
async fn production_saml_request_rollover_uses_only_the_active_signing_slot(
) -> pw_test_support::TestResult {
    let dir = tempdir()?;
    let (idp_key, idp_cert) = keypair(dir.path(), "idp")?;
    let (current_key, current_cert) = keypair(dir.path(), "sp-current")?;
    let (next_key, next_cert) = keypair(dir.path(), "sp-next")?;
    let (_wrong_key, wrong_cert) = keypair(dir.path(), "sp-wrong")?;
    let idp = Saml::idp(
        IdpConfig::builder(EntityId::try_new("https://idp.test")?)
            .sso_endpoint(SsoEndpoint::redirect("https://idp.test/login")?)
            .credentials(Credentials {
                signing_key: Some(PrivateKeyPem::new(&idp_key)),
                signing_certificate: Some(CertificatePem::new(&idp_cert)),
                ..Default::default()
            })
            .build()?,
    )?;
    let metadata = signed_idp_metadata(&idp, &idp_key, &idp_cert)?;
    let mut current = serde_json::json!({
        "schema_version": 1, "name": "saml-rollover", "revision": 0, "enabled": true,
        "kind": "saml", "metadata_xml": metadata, "issuer": "https://idp.test",
        "audience": "https://sp.test/saml", "assertion_consumer_url": "https://sp.test/acs",
        "binding": "http_post", "request_binding": "http_redirect",
        "mappings": [{"claim":"username","value":"operator","roles":["member"]}],
        "signing_certificates": ["idp-pin"], "sign_requests": true, "use_email_name_id": true,
        "signing_key": "current-key", "signing_certificate": "current-cert",
        "signing_key_next": "next-key", "signing_certificate_next": "next-cert",
        "signing_key_slot": "current"
    });
    let resource_current = serde_json::from_value(current.clone())?;
    current["signing_key_slot"] = "next".into();
    let resource_next = serde_json::from_value(current)?;
    let secrets = [
        ("idp-pin", idp_cert),
        ("current-key", current_key),
        ("current-cert", current_cert.clone()),
        ("next-key", next_key),
        ("next-cert", next_cert.clone()),
    ];
    let before = production_saml_login(resource_current, secrets.clone()).await?;
    let after = production_saml_login(resource_next, secrets).await?;
    let descriptor = |certificate: &str| -> pw_test_support::TestResult<SpDescriptor> {
        let sp = Saml::sp(
            SpConfig::builder(EntityId::try_new("https://sp.test/saml")?)
                .acs_endpoint(AcsEndpoint::post("https://sp.test/acs")?)
                .credentials(Credentials {
                    signing_certificate: Some(CertificatePem::new(certificate)),
                    ..Default::default()
                })
                .build()?,
        )?;
        Ok(SpDescriptor::from_metadata_xml_for(
            EntityId::try_new("https://sp.test/saml")?,
            sp.metadata_xml(),
            MetadataTrustPolicy::UnsignedForCompatibility,
        )?)
    };
    let verify = |start: &pw_sso::registry::LoginStart, certificate: &str| -> pw_test_support::TestResult {
        let peer = descriptor(certificate)?;
        idp.receive_sso(
            &peer,
            BrowserInput::<AuthnRequest>::redirect(start.redirect.query().ok_or("missing query")?),
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
        )?;
        Ok(())
    };
    verify(&before, &current_cert)?;
    assert!(verify(&before, &next_cert).is_err());
    verify(&after, &next_cert)?;
    assert!(verify(&after, &current_cert).is_err());
    assert!(verify(&before, &wrong_cert).is_err());
    assert!(verify(&after, &wrong_cert).is_err());
    Ok(())
}

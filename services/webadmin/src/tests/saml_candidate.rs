//! One deployment grant is loaded per process. Run the signed candidate case in a child so
//! neither credentials nor environment policy can leak into concurrently running tests.
use opensaml::{
    Attribute, AttributeValue, Attributes, AuthnRequest, BrowserInput, CertificatePem, Credentials,
    EntityId, IdpConfig, MetadataTrustPolicy, NameId, NameIdFormat, PrivateKeyPem, ReplayPolicy,
    RespondSso, Saml, SamlValidationContext, SpDescriptor, SsoEndpoint, Subject,
};
use pw_adminops::{sso::candidate::{ActivationInput, Controller, FinishInput}, sso_command::Command};
use pw_backend::{authority::AdmissionChecks, Backend, MemoryBackend};
use pw_sso::{
    registry::{CallbackInput, ProviderRegistry, SecretMapResolver},
    saml_document::read_candidate_yaml,
    transaction::LoginTransactionStore,
};
use pw_test_support::TestResult;
use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

const EXAMPLE: &str = include_str!("../../../../examples/config/resources/okta-saml.yaml");
const GRANT: &str = include_str!("../../../../examples/config/grants/okta-saml.json");
const FIXTURE: &str = "PW_TEST_SIGNED_CANDIDATE_DIR";
const NAME: &str = "okta";
const ISSUER: &str = "https://idp.example.com/okta-workforce";
const SP: &str = "https://pathwarden.example.com/saml";

fn identity_provider(key: &str, cert: &str) -> TestResult<Saml<opensaml::Idp>> {
    Ok(Saml::idp(
        IdpConfig::builder(EntityId::try_new(ISSUER)?)
            .sso_endpoint(SsoEndpoint::redirect("https://idp.example.com/login")?)
            .validation(opensaml::IdpValidationPolicy {
                authn_requests: opensaml::AuthnRequestValidationPolicy::RequireSigned,
                ..Default::default()
            })
            .credentials(Credentials {
                signing_key: Some(PrivateKeyPem::new(key)),
                signing_certificate: Some(CertificatePem::new(cert)),
                ..Default::default()
            })
            .build()?,
    )?)
}

#[tokio::test]
async fn signed_v2_saml_candidate_is_tested_before_publication() -> TestResult {
    if let Some(dir) = std::env::var_os(FIXTURE) {
        return exercise(Path::new(&dir)).await;
    }
    let dir = tempfile::tempdir()?;
    let (key, cert) = super::saml::keypair(dir.path(), "idp")?;
    super::saml::keypair(dir.path(), "sp")?;
    let idp = identity_provider(&key, &cert)?;
    let metadata = idp.metadata_xml().replacen(
        "<EntityDescriptor ",
        "<EntityDescriptor ID=\"_fixture\" ",
        1,
    );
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
    let mut grants: serde_json::Value = serde_json::from_str(GRANT)?;
    let registration = grants[0]["registration"]
        .as_object_mut()
        .ok_or("missing example grant")?;
    let url = registration
        .remove("metadata_url")
        .ok_or("missing metadata URL")?;
    let source = format!(
        "entity_descriptor_url: {}",
        url.as_str().ok_or("invalid URL")?
    );
    let yaml = EXAMPLE.replace(
        &source,
        &format!(
            "entity_descriptor: |-\n{}",
            signed
                .lines()
                .map(|line| format!("    {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
    );
    registration.insert("metadata_xml".into(), signed.trim_end_matches('\n').into());
    fs::write(dir.path().join("connector.yaml"), yaml)?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "tests::saml_candidate::signed_v2_saml_candidate_is_tested_before_publication",
            "--nocapture",
        ])
        .env(FIXTURE, dir.path())
        .env("PATHWARD_CANDIDATE_SECRET_POLICY", grants.to_string())
        .status()?;
    assert!(status.success(), "isolated candidate test failed");
    Ok(())
}

async fn exercise(dir: &Path) -> TestResult {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn pw_audit::Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
    let viewer: pw_rbac::Role =
        serde_json::from_value(serde_json::json!({"name":"viewer", "allow":[], "deny":[]}))?;
    let roles: Arc<dyn pw_rbac::RoleStore> =
        pw_rbac::BackendRoleStore::new(backend.clone(), audit.clone(), vec![viewer]).await?;
    let providers = ProviderRegistry::new();
    let read = |name| fs::read_to_string(dir.join(name));
    let idp_cert = read("idp.crt")?;
    let idp = identity_provider(&read("idp.key")?, &idp_cert)?;
    let resolver = SecretMapResolver::new([
        ("env:OKTA_METADATA_SIGNER".into(), idp_cert),
        ("env:OKTA_SP_KEY".into(), read("sp.key")?),
        ("env:OKTA_SP_CERT".into(), read("sp.crt")?),
    ])?;
    providers
        .start_backend(
            backend.clone(),
            audit.clone(),
            vec![],
            ["viewer".into()].into_iter().collect(),
            Arc::new(resolver),
            Arc::new(crate::OidcProviderFactory),
        )
        .await?;
    let lease = providers.wait_ready().await?;
    let checks = || AdmissionChecks::new(Vec::new(), lease.clone());
    let controller = || Controller {
        backend: &backend,
        audit: &audit,
        roles: &roles,
        providers: &providers,
        cluster: "main",
        actor: "operator",
        name: NAME,
    };
    let resource = read_candidate_yaml(fs::File::open(dir.join("connector.yaml"))?)?;
    assert!(controller()
        .save(checks(), 0, resource, "save")
        .await?
        .active_revision
        .is_none());
    let xml = Command::Metadata {
        expected_revision: 1,
        candidate_revision: 1,
    }
    .execute(controller(), checks(), "metadata")
    .await?;
    let xml = xml.as_str().ok_or("missing SP XML")?;
    assert!(!xml.contains("PRIVATE KEY"));
    let peer = SpDescriptor::from_metadata_xml_for(
        EntityId::try_new(SP)?,
        xml,
        MetadataTrustPolicy::UnsignedForCompatibility,
    )?;
    let publish = |expected| async move {
        controller()
            .activate(ActivationInput {
                checks: checks(), expected, candidate: 1, rollback: false, select: false,
                pointer_revision: None, tested_by: None, operation: "publish",
            })
            .await
    };
    assert!(publish(1).await.is_err());
    let tx = LoginTransactionStore::new(backend.clone(), Duration::from_secs(120));
    for groups in [&[][..], &["other"][..], &["other", "engineering"][..]] {
        let start = controller()
            .begin(checks(), 1, 1, &tx, "operator-browser")
            .await?;
        assert!(tx.consume_saml(&start.state, NAME, 1).await.is_err());
        let request = idp.receive_sso(
            &peer,
            BrowserInput::<AuthnRequest>::redirect(
                start.redirect.query().ok_or("missing signed request")?,
            ),
            SamlValidationContext::new(SystemTime::now(), ReplayPolicy::DisabledForCompatibility),
        )?;
        let mut attrs = vec![
            Attribute::new(
                "email",
                None,
                vec![AttributeValue::new("user@example.test")],
            ),
            Attribute::new("uid", None, vec![AttributeValue::new("immutable-123")]),
        ];
        if !groups.is_empty() {
            attrs.push(Attribute::new(
                "groups",
                None,
                groups.iter().map(|s| AttributeValue::new(*s)).collect(),
            ));
        }
        let reply = idp.respond_sso(
            &peer,
            &request,
            Subject::new(
                NameId::new("external", Some(NameIdFormat::Persistent)),
                vec![],
            ),
            RespondSso::post()
                .apply_web_browser_sso_generation_rules()
                .attributes(Attributes::new(attrs)),
        )?;
        let form = reply.post_form()?;
        let response = form
            .fields()
            .iter()
            .find(|f| f.name() == "SAMLResponse")
            .ok_or("missing signed response")?;
        let callback = CallbackInput {
            state: start.state.clone(),
            code: Some(response.value().into()),
            error: None,
            expected_nonce: None,
            pkce_verifier: None,
            redirect_uri: None,
            saml_request: None,
        };
        let finish = |callback| FinishInput {
            checks: checks(), expected: 1, candidate: 1, transactions: &tx,
            browser: "operator-browser", state: &start.state, callback,
        };
        let result = controller().finish(finish(callback.clone())).await?;
        assert!(controller().finish(finish(callback)).await.is_err());
        assert_eq!(result.result.passed, groups.contains(&"engineering"));
        if result.result.passed {
            assert_eq!(result.effective_roles, ["viewer"]);
        } else {
            assert!(result.effective_roles.is_empty());
        }
    }
    assert!(controller()
        .status(checks())
        .await?
        .active_revision
        .is_none());
    assert!(publish(0).await.is_err());
    let published = publish(1).await?;
    assert_eq!(published.published_candidate_revision, Some(1));
    assert_eq!(published.active_revision, Some(2));
    assert!(!published.default);
    Ok(())
}

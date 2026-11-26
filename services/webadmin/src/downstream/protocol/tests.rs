use super::{pairwise_subject, Protocol};
use crate::tests::saml::keypair;
use opensaml::{
    AcsEndpoint, AssertionSignaturePolicy, AuthnRequestSigningPolicy, BrowserInput, CertificatePem,
    Credentials, EntityId, FormField, IdpDescriptor, InMemoryReplayCache, MetadataTrustPolicy,
    PrivateKeyPem, RelayStateParam, ReplayPolicy, Saml, SamlValidationContext, SpConfig,
    SpValidationPolicy, SsoResponse, StartSso,
};
use pw_test_support::TestResult;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

fn provider(
    entity: &str,
    acs: &str,
    metadata: String,
    cert: String,
    allowed: &str,
    overlap: Option<String>,
) -> super::super::ServiceProvider {
    super::super::ServiceProvider {
        entity_id: entity.into(),
        idp_entity_id: "https://idp.test/metadata".into(),
        start_url: "https://idp.test/start".into(),
        idp_redirect_url: "https://idp.test/sso".into(),
        acs: acs.into(),
        metadata_xml: metadata,
        metadata_pin: String::new(),
        outbound_key_env: "IDP_KEY".into(),
        outbound_certificate: cert,
        overlap_certificate: overlap,
        subject_secret_env: "SUBJECT".into(),
        connector: "saml".into(),
        allowed_roles: Vec::new(),
        allowed_traits: vec![allowed.into()],
    }
}

#[test]
fn two_distinct_signed_sp_redirect_flows_are_accepted_and_correlated() -> TestResult {
    let dir = tempfile::tempdir()?;
    let (idp_a_key, idp_a_cert) = keypair(dir.path(), "idp-a")?;
    let (idp_b_key, idp_b_cert) = keypair(dir.path(), "idp-b")?;
    let (sp_a_key, sp_a_cert) = keypair(dir.path(), "sp-a")?;
    let (sp_b_key, sp_b_cert) = keypair(dir.path(), "sp-b")?;
    let mut validation = SpValidationPolicy::recommended();
    validation.authn_requests = AuthnRequestSigningPolicy::Sign;
    validation.assertions = AssertionSignaturePolicy::RequireSigned;
    let peer_a = |acs: &str| -> TestResult<_> {
        Ok(Saml::sp(
            SpConfig::builder(EntityId::try_new("https://sp-a.test/metadata")?)
                .acs_endpoint(AcsEndpoint::post(acs)?)
                .credentials(Credentials {
                    signing_key: Some(PrivateKeyPem::new(&sp_a_key)),
                    signing_certificate: Some(CertificatePem::new(&sp_a_cert)),
                    ..Default::default()
                })
                .validation(validation.clone())
                .build()?,
        )?)
    };
    let sp_a = peer_a("https://sp-a.test/acs")?;
    let other_acs = peer_a("https://sp-a.test/not-registered")?;
    let sp_b = Saml::sp(
        SpConfig::builder(EntityId::try_new("https://sp-b.test/metadata")?)
            .acs_endpoint(AcsEndpoint::post("https://sp-b.test/acs")?)
            .credentials(Credentials {
                signing_key: Some(PrivateKeyPem::new(&sp_b_key)),
                signing_certificate: Some(CertificatePem::new(&sp_b_cert)),
                ..Default::default()
            })
            .validation(validation)
            .build()?,
    )?;
    let (_, overlap_cert) = keypair(dir.path(), "idp-a-next")?;
    let spec_a = provider(
        "https://sp-a.test/metadata",
        "https://sp-a.test/acs",
        sp_a.metadata_xml().to_owned(),
        idp_a_cert,
        "role-a",
        Some(overlap_cert),
    );
    let mut spec_b = provider(
        "https://sp-b.test/metadata",
        "https://sp-b.test/acs",
        sp_b.metadata_xml().to_owned(),
        idp_b_cert,
        "role-b",
        None,
    );
    spec_b.idp_entity_id = "https://other-idp.test/metadata".into();
    spec_b.idp_redirect_url = "https://other-idp.test/sso".into();
    let protocol_a =
        Protocol::build(&spec_a, "tenant-a", &idp_a_key, &[7; 32]).map_err(|e| format!("{e:?}"))?;
    let protocol_b =
        Protocol::build(&spec_b, "tenant-b", &idp_b_key, &[7; 32]).map_err(|e| format!("{e:?}"))?;
    let descriptor = |protocol: &Protocol, issuer: &str| {
        IdpDescriptor::from_metadata_xml_for(
            EntityId::try_new(issuer)?,
            protocol.metadata(),
            MetadataTrustPolicy::UnsignedForCompatibility,
        )
    };
    let descriptor_a = descriptor(&protocol_a, &spec_a.idp_entity_id)?;
    let descriptor_b = descriptor(&protocol_b, &spec_b.idp_entity_id)?;
    assert_eq!(
        descriptor_a
            .metadata()
            .x509_certificates(opensaml::constants::CertUse::Signing)
            .len(),
        2
    );
    let now = SystemTime::now();
    let wrong = other_acs.start_sso(&descriptor_a, StartSso::redirect())?;
    let wrong_url = reqwest::Url::parse(wrong.outbound.redirect_url()?)?;
    assert!(protocol_a
        .verify(wrong_url.query().ok_or("missing signed request")?, now)
        .is_err());
    let started_a = sp_a.start_sso(
        &descriptor_a,
        StartSso::redirect().relay_state(RelayStateParam::try_from_option(Some(
            "relay state".to_string(),
        ))?),
    )?;
    let started_b = sp_b.start_sso(
        &descriptor_b,
        StartSso::redirect().relay_state(RelayStateParam::try_from_option(Some(
            "relay state".to_string(),
        ))?),
    )?;
    let query_a = reqwest::Url::parse(started_a.outbound.redirect_url()?)?
        .query()
        .ok_or("missing query")?
        .to_owned();
    let query_b = reqwest::Url::parse(started_b.outbound.redirect_url()?)?
        .query()
        .ok_or("missing query")?
        .to_owned();
    assert!(protocol_a.verify(&query_b, now).is_err());
    assert!(protocol_a
        .verify(&query_a, now + Duration::from_secs(600))
        .is_err());
    let unsigned = query_a
        .split('&')
        .filter(|field| !field.starts_with("Signature=") && !field.starts_with("SigAlg="))
        .collect::<Vec<_>>()
        .join("&");
    assert!(protocol_a.verify(&unsigned, now).is_err());
    let verified_a = protocol_a
        .verify(&query_a, now)
        .map_err(|e| format!("{e:?}"))?;
    let verified_b = protocol_b.verify(&query_b, now)?;
    let traits = BTreeMap::from([
        ("role-a".to_string(), vec!["alpha".to_string()]),
        ("role-b".into(), vec!["beta".into()]),
        ("private".into(), vec!["hidden".into()]),
    ]);
    let post_a = protocol_a.issue(
        &verified_a,
        "same-user",
        &traits,
        now,
        now + Duration::from_secs(120),
    )?;
    let post_b = protocol_b.issue(
        &verified_b,
        "same-user",
        &traits,
        now,
        now + Duration::from_secs(120),
    )?;
    let mut cache = InMemoryReplayCache::new();
    let fields_a = vec![
        FormField::new("SAMLResponse", post_a.saml_response.clone()),
        FormField::new(
            "RelayState",
            post_a.relay_state.clone().ok_or("missing relay state")?,
        ),
    ];
    let fields_b = vec![
        FormField::new("SAMLResponse", post_b.saml_response.clone()),
        FormField::new(
            "RelayState",
            post_b.relay_state.clone().ok_or("missing relay state")?,
        ),
    ];
    assert_eq!(post_a.relay_state.as_deref(), Some("relay state"));
    assert!(sp_b
        .finish_sso(
            &descriptor_b,
            &started_b.pending,
            BrowserInput::<SsoResponse>::post(fields_a.clone()),
            SamlValidationContext::new(now, ReplayPolicy::DisabledForCompatibility)
        )
        .is_err());
    let session_a = sp_a.finish_sso(
        &descriptor_a,
        &started_a.pending,
        BrowserInput::<SsoResponse>::post(fields_a.clone()),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?;
    let session_b = sp_b.finish_sso(
        &descriptor_b,
        &started_b.pending,
        BrowserInput::<SsoResponse>::post(fields_b),
        SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache)),
    )?;
    assert_ne!(session_a.name_id().value(), session_b.name_id().value());
    assert!(sp_a
        .finish_sso(
            &descriptor_a,
            &started_a.pending,
            BrowserInput::<SsoResponse>::post(fields_a),
            SamlValidationContext::new(now, ReplayPolicy::RequireCache(&mut cache))
        )
        .is_err());
    for (session, expected) in [(session_a, "role-a"), (session_b, "role-b")] {
        let names = session
            .attributes()
            .as_slice()
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>();
        assert_eq!(names, [expected]);
    }
    Ok(())
}

#[test]
fn pairwise_subject_uses_length_framed_namespace_and_subject() -> TestResult {
    let key = b"01234567890123456789012345678901";
    assert_ne!(
        pairwise_subject(key, "ab", "c")?,
        pairwise_subject(key, "a", "bc")?
    );
    Ok(())
}

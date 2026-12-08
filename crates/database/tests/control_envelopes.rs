use pw_database::{DatabaseCancelV1, DatabaseOpenV1, DatabaseProtocol, MAX_CONTROL_ENVELOPE_BYTES};
use pw_test_support::TestResult;

#[test]
fn open_envelope_roundtrips_and_rejects_untrusted_shapes() -> TestResult {
    let envelope = DatabaseOpenV1::new(
        "payments".into(),
        DatabaseProtocol::PostgreSql,
        "session-1".into(),
        "payments".into(),
        "reader".into(),
        "revision-1".into(),
    )?;
    assert_eq!(DatabaseOpenV1::decode(&envelope.encode()?)?, envelope);
    assert!(DatabaseOpenV1::decode(
        br#"{"version":2,"resource":"payments","protocol":"postgre_sql","session_id":"s"}"#
    )
    .is_err());
    assert!(DatabaseOpenV1::decode(br#"{"version":1,"resource":"payments","protocol":"postgre_sql","session_id":"s","extra":true}"#).is_err());
    Ok(())
}

#[test]
fn cancel_envelope_is_bounded_and_versioned() -> TestResult {
    let envelope = DatabaseCancelV1::new("session-1".into())?;
    assert_eq!(DatabaseCancelV1::decode(&envelope.encode()?)?, envelope);
    assert!(DatabaseCancelV1::decode(&vec![b'x'; MAX_CONTROL_ENVELOPE_BYTES + 1]).is_err());
    assert!(DatabaseCancelV1::decode(br#"{"version":3,"session_id":"session-1"}"#).is_err());
    Ok(())
}

#[test]
fn upstream_credentials_are_not_serializable_or_debug_visible() -> TestResult {
    let credential = pw_database::UpstreamCredentialV1::new(
        "reader".into(),
        b"certificate".to_vec(),
        b"private-key".to_vec(),
        std::time::SystemTime::now() + std::time::Duration::from_secs(60),
    )?;
    let debug = format!("{credential:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("private-key"));
    assert_eq!(credential.private_key_pem(), b"private-key");
    Ok(())
}

#[test]
fn upstream_credential_transport_is_versioned_bounded_and_strict() -> TestResult {
    let credential = pw_database::UpstreamCredentialV1::new(
        "reader".into(),
        b"certificate".to_vec(),
        b"private-key".to_vec(),
        std::time::SystemTime::now() + std::time::Duration::from_secs(60),
    )?;
    let encoded = credential.encode_for_transport()?;
    let decoded = pw_database::UpstreamCredentialV1::decode_from_transport(&encoded)?;
    assert_eq!(decoded.username, "reader");
    assert_eq!(decoded.client_certificate_pem(), b"certificate");
    assert_eq!(decoded.private_key_pem(), b"private-key");
    assert!(pw_database::UpstreamCredentialV1::decode_from_transport(
        br#"{"version":2,"username":"reader","client_certificate_pem":[1],"private_key_pem":[1],"expires_at_secs":4102444800}"#,
    )
    .is_err());
    assert!(pw_database::UpstreamCredentialV1::decode_from_transport(
        br#"{"version":1,"username":"reader","client_certificate_pem":[1],"private_key_pem":[1],"expires_at_secs":4102444800,"extra":true}"#,
    )
    .is_err());
    Ok(())
}

#[tokio::test]
async fn mounted_client_ca_issues_one_short_lived_secret_credential() -> TestResult {
    use pw_database::{
        OperatorMountedClientCaProvider, UpstreamCredentialProvider, UpstreamCredentialRequest,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};

    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let provider =
        OperatorMountedClientCaProvider::from_mounted_pem(ca_cert.pem(), ca_key.serialize_pem())?;
    let expiry = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    let credential = provider
        .issue(UpstreamCredentialRequest {
            resource: "payments".into(),
            upstream_username: "reader".into(),
            session_id: "session-1".into(),
            expires_at: expiry,
        })
        .await?;
    assert_eq!(credential.username, "reader");
    assert_eq!(credential.expires_at, expiry);
    assert!(std::str::from_utf8(credential.client_certificate_pem())?.contains("BEGIN CERTIFICATE"));
    assert!(std::str::from_utf8(credential.private_key_pem())?.contains("BEGIN PRIVATE KEY"));
    assert!(!format!("{provider:?}").contains("PRIVATE KEY"));
    Ok(())
}

use pw_database::{
    CapturePolicy, DatabaseNamePolicy, DatabaseProtocol, DatabaseResource, IdentityMapping,
    RelaySelector, SessionPolicy, TlsPolicy, UpdateEffect, UpstreamEndpoint,
};
use pw_test_support::{required, TestResult};

fn valid_resource() -> DatabaseResource {
    DatabaseResource {
        name: "payments".into(),
        enabled: true,
        protocol: DatabaseProtocol::PostgreSql,
        relay_selector: RelaySelector::Named("payments-relay".into()),
        upstream: UpstreamEndpoint {
            host: "postgres.internal.example".into(),
            port: 5432,
        },
        tls: TlsPolicy {
            server_name: "postgres.internal.example".into(),
            ca_bundle_ref: "db-ca-prod".into(),
        },
        identity_mapping: IdentityMapping::Trait {
            trait_name: "db_user".into(),
            allowed_users: ["analytics".into(), "payments_ro".into()].into(),
        },
        database_policy: DatabaseNamePolicy::Exact(["payments".into()].into()),
        credential_provider: "payments-client-ca".into(),
        session_policy: SessionPolicy {
            max_ttl_secs: 3600,
            terminate_existing_on_security_change: true,
        },
        capture_policy: CapturePolicy::default(),
    }
}

type ResourceMutation = Box<dyn Fn(&mut DatabaseResource)>;

#[test]
fn valid_postgresql_resource_validates_and_resolves_only_mapped_values() -> TestResult {
    let resource = valid_resource();
    resource.validate()?;

    assert_eq!(
        resource.resolve_upstream_user(&[("db_user", "analytics")]),
        Some("analytics".into())
    );
    assert_eq!(resource.resolve_upstream_user(&[("db_user", "root")]), None);
    assert!(resource.allows_database("payments"));
    assert!(!resource.allows_database("postgres"));
    Ok(())
}

#[test]
fn insecure_or_underconstrained_resources_are_rejected() {
    let cases: Vec<(&str, ResourceMutation)> = vec![
        ("empty name", Box::new(|r| r.name.clear())),
        (
            "missing relay",
            Box::new(|r| r.relay_selector = RelaySelector::Named("".into())),
        ),
        (
            "invalid host",
            Box::new(|r| r.upstream.host = " bad host ".into()),
        ),
        ("zero port", Box::new(|r| r.upstream.port = 0)),
        (
            "missing server name",
            Box::new(|r| r.tls.server_name.clear()),
        ),
        (
            "missing CA reference",
            Box::new(|r| r.tls.ca_bundle_ref.clear()),
        ),
        (
            "unconstrained mapping",
            Box::new(|r| r.identity_mapping = IdentityMapping::Fixed("".into())),
        ),
        (
            "empty database allowlist",
            Box::new(|r| r.database_policy = DatabaseNamePolicy::Exact(Default::default())),
        ),
        (
            "missing credential provider",
            Box::new(|r| r.credential_provider.clear()),
        ),
        ("zero TTL", Box::new(|r| r.session_policy.max_ttl_secs = 0)),
        (
            "capture limit too large",
            Box::new(|r| r.capture_policy.max_statement_bytes = 1024 * 1024 + 1),
        ),
    ];

    for (name, mutate) in cases {
        let mut resource = valid_resource();
        mutate(&mut resource);
        assert!(resource.validate().is_err(), "{name} must be rejected");
    }
}

#[test]
fn security_sensitive_changes_terminate_existing_sessions() -> TestResult {
    let old = valid_resource();

    let mut security_change = old.clone();
    security_change.tls.ca_bundle_ref = "replacement-ca".into();
    assert_eq!(
        old.update_effect(&security_change)?,
        UpdateEffect::TerminateExisting
    );

    let mut non_authority_change = old.clone();
    non_authority_change.capture_policy.enabled = true;
    assert_eq!(
        old.update_effect(&non_authority_change)?,
        UpdateEffect::NewSessionsOnly
    );

    let mut disabled = old.clone();
    disabled.enabled = false;
    assert_eq!(
        old.update_effect(&disabled)?,
        UpdateEffect::TerminateExisting
    );
    Ok(())
}

#[test]
fn schema_has_no_password_or_tls_bypass_field() -> TestResult {
    let encoded = serde_json::to_value(valid_resource())?;
    let object = required(
        encoded.as_object(),
        "database resource JSON is not an object",
    )?;
    assert!(!object.contains_key("password"));
    assert!(!object.contains_key("tls_verify"));
    assert!(!object.contains_key("insecure_skip_verify"));
    Ok(())
}

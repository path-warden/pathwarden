use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::MemoryBackend;
use pw_ca::{CaType, CertAuthority, Encryptor};
use pw_federation::{complete_trusted, validate_role_map, JoinAccepted, RoleMap, RoleMapEntry, TrustStore, TrustedClusterInput};
use pw_test_support::TestResult;
use std::sync::Arc;
use std::time::SystemTime;

fn intent(id: &str) -> AuditIntent {
    AuditIntent::new(AuditEvent::new("federation.joined").for_operation(id, "commit"), Vec::new(), None)
}

#[test]
fn role_map_accepts_exact_and_wildcard_patterns() -> TestResult {
    validate_role_map(&RoleMap(vec![
        RoleMapEntry { remote: "admin".into(), local: vec!["leaf-admin".into()] },
        RoleMapEntry { remote: "*".into(), local: vec!["readonly".into()] },
    ]))?;
    Ok(())
}

#[test]
fn role_map_rejects_unsupported_patterns_and_empty_targets() {
    for role_map in [
        RoleMap(vec![RoleMapEntry { remote: "admin*".into(), local: vec!["reader".into()] }]),
        RoleMap(vec![RoleMapEntry { remote: "admin".into(), local: vec!["reader/view".into()] }]),
        RoleMap(vec![RoleMapEntry { remote: "admin".into(), local: Vec::new() }]),
    ] {
        assert!(validate_role_map(&role_map).is_err());
    }
}

#[test]
fn role_map_parser_rejects_any_malformed_chunk() -> TestResult {
    assert!(pw_federation::parse_role_map("admin=reader;broken").is_err());
    assert!(pw_federation::parse_role_map("admin=reader,").is_err());
    assert!(pw_federation::parse_role_map("=reader").is_err());
    assert_eq!(pw_federation::parse_role_map("")?, RoleMap::default());
    Ok(())
}

#[tokio::test]
async fn authoritative_trust_write_rejects_invalid_role_map() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let store = TrustStore::new(backend.clone());
    let ca = CertAuthority::load_or_init(
        "root",
        Encryptor::from_master(b"root")?,
        backend,
        audit.clone(),
    ).await?;
    let trust = ca.trust_view(CaType::Tls).await?.into_signed();
    let anchor = ca.recovery_anchor().await?;
    let result = complete_trusted(
        &store,
        TrustedClusterInput {
            name: "root".into(),
            root_proxy_addr: "root:443".into(),
            tunnel_addr: "root:443".into(),
            role_map: RoleMap(vec![RoleMapEntry { remote: "admin*".into(), local: vec!["reader".into()] }]),
            root_recovery_ca_pem: anchor.clone(),
        },
        JoinAccepted { root_trust: trust, root_recovery_ca_pem: anchor },
        SystemTime::now(),
        audit,
        intent("invalid-map"),
    ).await;
    assert!(result.is_err());
    assert!(store.get_trusted("root").await?.is_none());
    Ok(())
}

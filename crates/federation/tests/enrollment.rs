use pw_audit::{AuditEvent, AuditIntent, BackendLog, Log};
use pw_backend::MemoryBackend;
use pw_ca::{CertAuthority, Encryptor};
use pw_federation::{
    complete_trusted, FederationTokens, JoinAcceptanceRequest, JoinRequest, RoleMap, RoleMapEntry,
    TrustStore, TrustedClusterInput,
};
use pw_test_support::{required, TestResult};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

fn intent(id: &str) -> AuditIntent {
    AuditIntent::new(
        AuditEvent::new("federation.joined").for_operation(id, "commit"),
        Vec::new(),
        None,
    )
}

async fn authority(cluster: &str) -> TestResult<CertAuthority> {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    Ok(CertAuthority::load_or_init(
        cluster,
        Encryptor::from_master(cluster.as_bytes())?,
        backend,
        audit,
    )
    .await?)
}

#[tokio::test]
async fn lost_responses_recover_only_the_exact_accepted_current_trust() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let tokens = FederationTokens::new(backend.clone());
    let root = TrustStore::new(backend.clone());
    let root_ca = authority("root").await?;
    let leaf_ca = authority("leaf").await?;
    let now = SystemTime::now();
    tokens
        .mint_audited(
            "scoped-join",
            Some(now + Duration::from_secs(60)),
            audit.clone(),
            intent("mint-root-join"),
        )
        .await?;
    let request = JoinRequest {
        leaf_name: "leaf".into(),
        leaf_trust: leaf_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
        leaf_recovery_ca_pem: leaf_ca.recovery_anchor().await?,
    };
    let root_trust = root_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed();
    let root_anchor = root_ca.recovery_anchor().await?;
    let accepted = tokens
        .consume_and_accept_leaf(
            &root,
            "scoped-join",
            JoinAcceptanceRequest {
                request: request.clone(),
                root_trust: root_trust.clone(),
                root_recovery_ca_pem: root_anchor.clone(),
            },
            now,
            audit.clone(),
        )
        .await?;
    let restarted = FederationTokens::new(backend.clone());
    let restarted_root = TrustStore::new(backend);
    let recovered = restarted
        .consume_and_accept_leaf(
            &restarted_root,
            "scoped-join",
            JoinAcceptanceRequest {
                request: request.clone(),
                root_trust,
                root_recovery_ca_pem: root_anchor,
            },
            now,
            audit.clone(),
        )
        .await?;
    assert_eq!(accepted, recovered);
    let remote = required(root.get_remote("leaf").await?, "accepted leaf")?;
    assert_eq!(remote.leaf_trust, request.leaf_trust);
    assert!(!serde_json::to_string(&remote)?.contains("PRIVATE KEY"));
    let mut altered = request.clone();
    altered.leaf_trust.signature.push('x');
    assert!(restarted
        .consume_and_accept_leaf(
            &root,
            "scoped-join",
            JoinAcceptanceRequest {
                request: altered,
                root_trust: accepted.root_trust.clone(),
                root_recovery_ca_pem: accepted.root_recovery_ca_pem.clone(),
            },
            now,
            audit.clone()
        )
        .await
        .is_err());

    let leaf_backend = MemoryBackend::new();
    let leaf_audit: Arc<dyn Log> = Arc::new(BackendLog::new(leaf_backend.clone()));
    let leaf = TrustStore::new(leaf_backend.clone());
    let input = TrustedClusterInput {
        name: "root".into(),
        root_proxy_addr: "root:443".into(),
        tunnel_addr: "root:443".into(),
        role_map: RoleMap(vec![RoleMapEntry {
            remote: "admin".into(),
            local: vec!["readonly".into()],
        }]),
        root_recovery_ca_pem: accepted.root_recovery_ca_pem.clone(),
    };
    let receipt = complete_trusted(
        &leaf,
        input.clone(),
        accepted.clone(),
        now,
        leaf_audit.clone(),
        intent("leaf-join"),
    )
    .await?;
    let restarted_leaf = TrustStore::new(leaf_backend);
    let replay = complete_trusted(
        &restarted_leaf,
        input.clone(),
        accepted.clone(),
        now + Duration::from_secs(1),
        leaf_audit.clone(),
        intent("leaf-join"),
    )
    .await?;
    assert_eq!(receipt.committed_revision, replay.committed_revision);
    assert!(complete_trusted(
        &leaf,
        input.clone(),
        accepted.clone(),
        now,
        leaf_audit.clone(),
        intent("unrelated-join")
    )
    .await
    .is_err());
    assert_eq!(
        pw_federation::map_roles(
            &required(leaf.get_trusted("root").await?, "trusted root")?.role_map,
            &["admin".into()]
        ),
        vec!["readonly"]
    );
    let mut changed = input;
    changed.role_map = RoleMap::default();
    assert!(complete_trusted(
        &leaf,
        changed,
        accepted.clone(),
        now,
        leaf_audit.clone(),
        intent("leaf-join")
    )
    .await
    .is_err());
    root.set_remote_enabled("leaf", false).await?;
    assert!(restarted
        .consume_and_accept_leaf(
            &root,
            "scoped-join",
            JoinAcceptanceRequest {
                request,
                root_trust: accepted.root_trust,
                root_recovery_ca_pem: accepted.root_recovery_ca_pem,
            },
            now,
            audit
        )
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn invalid_signed_peer_material_does_not_consume_the_join_token() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let tokens = FederationTokens::new(backend.clone());
    let root = TrustStore::new(backend);
    let root_ca = authority("root-invalid").await?;
    let leaf_ca = authority("leaf").await?;
    let now = SystemTime::now();
    tokens
        .mint_audited("ca-bound-join", None, audit.clone(), intent("mint-ca-join"))
        .await?;
    let valid_leaf = leaf_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed();
    let anchor = leaf_ca.recovery_anchor().await?;
    let mut invalid = valid_leaf.clone();
    invalid.signature.push('x');
    let bad = JoinRequest {
        leaf_name: "leaf".into(),
        leaf_trust: invalid,
        leaf_recovery_ca_pem: anchor.clone(),
    };
    assert!(tokens
        .consume_and_accept_leaf(
            &root,
            "ca-bound-join",
            JoinAcceptanceRequest {
                request: bad,
                root_trust: root_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
                root_recovery_ca_pem: root_ca.recovery_anchor().await?,
            },
            now,
            audit.clone()
        )
        .await
        .is_err());
    assert!(root.get_remote("leaf").await?.is_none());
    let valid = JoinRequest {
        leaf_name: "leaf".into(),
        leaf_trust: valid_leaf,
        leaf_recovery_ca_pem: anchor,
    };
    let accepted = tokens
        .consume_and_accept_leaf(
            &root,
            "ca-bound-join",
            JoinAcceptanceRequest {
                request: valid.clone(),
                root_trust: root_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
                root_recovery_ca_pem: root_ca.recovery_anchor().await?,
            },
            now,
            audit.clone(),
        )
        .await?;
    assert_eq!(accepted.root_trust.cluster, "root-invalid");
    assert_eq!(
        required(root.get_remote("leaf").await?, "accepted leaf")?.leaf_trust,
        valid.leaf_trust
    );
    Ok(())
}

#[tokio::test]
async fn recovery_anchor_substitution_is_rejected_before_persistence() -> TestResult {
    let backend = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let store = TrustStore::new(backend);
    let root_ca = authority("root-anchor").await?;
    let leaf_ca = authority("leaf-anchor").await?;
    let accepted = pw_federation::JoinAccepted {
        root_trust: root_ca.trust_view(pw_ca::CaType::Tls).await?.into_signed(),
        root_recovery_ca_pem: root_ca.recovery_anchor().await?,
    };
    let input = TrustedClusterInput {
        name: "root-anchor".into(),
        root_proxy_addr: "root:443".into(),
        tunnel_addr: "root:443".into(),
        role_map: RoleMap::default(),
        root_recovery_ca_pem: leaf_ca.recovery_anchor().await?,
    };
    assert!(complete_trusted(
        &store,
        input,
        accepted,
        SystemTime::now(),
        audit,
        intent("anchor-mismatch")
    )
    .await
    .is_err());
    assert!(store.get_trusted("root-anchor").await?.is_none());
    Ok(())
}

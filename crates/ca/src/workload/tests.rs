use super::Purpose;
use crate::{CaType, CertAuthority, Encryptor, Issuer};
use pw_audit::BackendLog;
use pw_backend::{Backend, Item, MemoryBackend};
use pw_test_support::TestResult;
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

async fn authority() -> TestResult<(CertAuthority, Arc<MemoryBackend>)> {
    let backend = MemoryBackend::new();
    let enabled = Item::new("/workload_identity/enabled", b"\"pending\"".to_vec());
    backend.create(enabled).await?;
    let pin = Item::new("/workload_identity/trust_domain", b"example.test".to_vec());
    backend.create(pin).await?;
    let audit: Arc<dyn pw_audit::Log> = Arc::new(BackendLog::new(backend.clone()));
    let ca = CertAuthority::load_or_init(
        "test-cluster",
        Encryptor::from_master(b"workload-test-key")?,
        backend.clone(),
        audit,
    )
    .await?;
    Ok((ca, backend))
}

#[tokio::test]
async fn concurrent_bootstrap_and_restart_preserve_keys() -> TestResult {
    let backend = MemoryBackend::new();
    let a = CertAuthority::load_or_init(
        "test-cluster",
        Encryptor::from_master(b"workload-test-key")?,
        backend.clone(),
        Arc::new(BackendLog::new(backend.clone())),
    )
    .await?;
    // Ordinary CA startup neither provisions nor implicitly authorizes workload signers.
    assert!(a.init_workload_signers("example.test").await.is_err());
    for key in [
        super::manifest_key("example.test"),
        super::workload_key("example.test", Purpose::X509),
        super::workload_key("example.test", Purpose::Jwt),
        super::BOOTSTRAPPED.to_owned(),
    ] {
        assert!(matches!(
            backend.get(&key).await,
            Err(pw_errs::Error::NotFound(_))
        ));
    }
    backend
        .create(Item::new(
            "/workload_identity/enabled",
            b"\"pending\"".to_vec(),
        ))
        .await?;
    backend
        .create(Item::new(
            "/workload_identity/trust_domain",
            b"example.test".to_vec(),
        ))
        .await?;
    let b = CertAuthority::load_or_init(
        "test-cluster",
        Encryptor::from_master(b"workload-test-key")?,
        backend.clone(),
        Arc::new(BackendLog::new(backend.clone())),
    )
    .await?;
    let (ra, rb) = tokio::join!(
        a.init_workload_signers("example.test"),
        b.init_workload_signers("example.test")
    );
    ra?;
    rb?;
    let bundle = a.workload_bundle("example.test").await?;
    assert_eq!(b.workload_bundle("example.test").await?, bundle);
    let first = a
        .active_workload_signer("example.test", Purpose::Jwt)
        .await?;
    let reopened = CertAuthority::load_or_init(
        "test-cluster",
        Encryptor::from_master(b"workload-test-key")?,
        backend.clone(),
        Arc::new(BackendLog::new(backend.clone())),
    )
    .await?;
    let second = reopened
        .active_workload_signer("example.test", Purpose::Jwt)
        .await?;
    assert_eq!(first.revision(), second.revision());
    assert_eq!(reopened.workload_bundle("example.test").await?, bundle);
    Ok(())
}

#[tokio::test]
async fn bundle_is_public_and_foreign_domain_refused() -> TestResult {
    let (ca, _) = authority().await?;
    ca.init_workload_signers("example.test").await?;
    let bundle = ca.workload_bundle("example.test").await?;
    assert_eq!(
        bundle
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    assert!(ca.init_workload_signers("foreign.test").await.is_err());
    assert!(ca.workload_bundle("foreign.test").await.is_err());
    Ok(())
}
#[tokio::test]
async fn partial_loss_and_tampering_fail_closed() -> TestResult {
    let (ca, backend) = authority().await?;
    assert!(ca.workload_bundle("example.test").await.is_err());
    ca.init_workload_signers("example.test").await?;
    backend
        .delete("/workload/signers/example.test/jwt/active")
        .await?;
    assert!(ca.init_workload_signers("example.test").await.is_err());
    assert!(ca.workload_bundle("example.test").await.is_err());
    let (ca2, backend2) = authority().await?;
    ca2.init_workload_signers("example.test").await?;
    let x509 = backend2
        .get("/workload/signers/example.test/x509/active")
        .await?;
    backend2
        .put(Item::new(
            "/workload/signers/example.test/jwt/active",
            x509.value,
        ))
        .await?;
    assert!(ca2.workload_bundle("example.test").await.is_err());
    backend2
        .delete("/workload/signers/example.test/manifest")
        .await?;
    assert!(ca2.init_workload_signers("example.test").await.is_err());
    Ok(())
}

#[tokio::test]
async fn retained_issuer_never_rekeys_and_suspension_fences_stale_signers() -> TestResult {
    let (ca, backend) = authority().await?;
    let domain = "example.test";
    ca.init_workload_signers(domain).await?;
    let bundle = ca.workload_bundle(domain).await?;
    let old = ca.active_workload_signer(domain, Purpose::Jwt).await?;
    backend
        .put(Item::new(super::ENABLED, br#""suspended""#))
        .await?;
    assert_eq!(ca.workload_bundle(domain).await?, bundle);
    assert!(backend.watermark(old.authority_conditions()).await.is_err());
    for purpose in [Purpose::X509, Purpose::Jwt] {
        assert!(ca.active_workload_signer(domain, purpose).await.is_err());
    }
    backend
        .delete_range("/workload/signers/", "/workload/signers0")
        .await?;
    backend.delete(super::BOOTSTRAPPED).await?;
    backend
        .put(Item::new(super::ENABLED, br#""active""#))
        .await?;
    assert!(ca.init_workload_signers(domain).await.is_err());
    assert!(backend.get(&super::manifest_key(domain)).await.is_err());
    Ok(())
}

#[tokio::test]
async fn legacy_ca_trust_is_unchanged() -> TestResult {
    let (ca, _) = authority().await?;
    let before_tls = ca.ca_certs(CaType::Tls).await?;
    let before_jwt = ca.ca_certs(CaType::Jwt).await?;
    let before_ssh = ca.ca_certs(CaType::Ssh).await?;
    ca.init_workload_signers("example.test").await?;
    assert_eq!(before_tls, ca.ca_certs(CaType::Tls).await?);
    assert_eq!(before_jwt, ca.ca_certs(CaType::Jwt).await?);
    assert_eq!(before_ssh, ca.ca_certs(CaType::Ssh).await?);
    Ok(())
}

#[tokio::test]
async fn both_purposes_rotate_through_reload_with_managed_ack() -> TestResult {
    let (ca, backend) = authority().await?;
    ca.init_workload_signers("example.test").await?;
    for purpose in [Purpose::X509, Purpose::Jwt] {
        backend
            .create(Item::new(
                super::observer_set_key("example.test", purpose),
                b"set-1".to_vec(),
            ))
            .await?;
        backend
            .create(Item::new(
                super::observer_key("example.test", purpose, "instance-a"),
                b"managed".to_vec(),
            ))
            .await?;
        let published = ca
            .publish_workload_rotation("example.test", purpose, "rotate-1", "test", Vec::new())
            .await?;
        assert_eq!(published.phase, super::WorkloadRotationPhase::Published);
        assert_eq!(published.pending_observers, ["instance-a"]);
        assert!(ca
            .switch_workload_rotation("example.test", purpose, "rotate-1", "operator", Vec::new())
            .await
            .is_err());
        assert_eq!(
            ca.workload_bundle("example.test")
                .await?
                .get("keys")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(3)
        );
        ca.acknowledge_workload_rotation(
            "example.test",
            purpose,
            "rotate-1",
            super::ObserverLease {
                instance_id: "instance-a",
                actor: "test",
                valid_until: SystemTime::now() + Duration::from_secs(30),
            },
            Vec::new(),
        )
        .await?;
        let stale = ca.active_workload_signer("example.test", purpose).await?;
        let replica = CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"workload-test-key")?,
            backend.clone(),
            Arc::new(BackendLog::new(backend.clone())),
        )
        .await?;
        let switched = replica
            .switch_workload_rotation("example.test", purpose, "rotate-1", "test", Vec::new())
            .await?;
        // Model TTL cleanup after switch without advancing the signer's lifetime.
        for guard in backend
            .get_range("/audit/guards/", "/audit/guards0", 0)
            .await?
        {
            if guard.expires.is_some() {
                backend.delete(&guard.key).await?;
            }
        }
        assert!(backend
            .watermark(stale.authority_conditions())
            .await
            .is_err());
        assert_eq!(
            ca.workload_bundle("example.test")
                .await?
                .get("keys")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(3)
        );
        let deadline = switched.retire_after.ok_or("missing overlap deadline")?;
        assert!(ca
            .retire_at(
                "example.test",
                purpose,
                "rotate-1",
                "test",
                Vec::new(),
                deadline - Duration::from_secs(1)
            )
            .await
            .is_err());
        let retired = ca
            .retire_at(
                "example.test",
                purpose,
                "rotate-1",
                "test",
                Vec::new(),
                deadline,
            )
            .await?;
        assert_eq!(retired.phase, super::WorkloadRotationPhase::Stable);
        assert_eq!(
            replica.workload_bundle("example.test").await?["keys"]
                .as_array()
                .map(Vec::len),
            Some(2)
        );
    }
    let reopened = CertAuthority::load_or_init(
        "test-cluster",
        Encryptor::from_master(b"workload-test-key")?,
        backend.clone(),
        Arc::new(BackendLog::new(backend)),
    )
    .await?;
    for purpose in [Purpose::X509, Purpose::Jwt] {
        assert!(reopened
            .active_workload_signer("example.test", purpose)
            .await
            .is_ok());
    }
    Ok(())
}

#[tokio::test]
async fn emergency_fence_from_genesis_with_public_bundle_distrust() -> TestResult {
    let (ca, backend) = authority().await?;
    ca.init_workload_signers("example.test").await?;
    let signer = ca
        .active_workload_signer("example.test", Purpose::Jwt)
        .await?;
    ca.emergency_fence_workload_signer("example.test", Purpose::Jwt, "operator", Vec::new())
        .await?;
    assert!(ca
        .active_workload_signer("example.test", Purpose::Jwt)
        .await
        .is_err());
    assert_eq!(
        ca.workload_bundle("example.test")
            .await?
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    assert!(backend
        .watermark(signer.authority_conditions())
        .await
        .is_err());
    ca.emergency_fence_workload_signer("example.test", Purpose::X509, "operator", Vec::new())
        .await?;
    assert_eq!(
        ca.workload_bundle("example.test").await?,
        serde_json::json!({"keys":[]})
    );
    Ok(())
}

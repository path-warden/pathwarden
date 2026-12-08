use pw_audit::{BackendLog, Log};
use pw_backend::{Backend, MemoryBackend};
use pw_ca::{pem_to_der, CaType, CertAuthority, Encryptor, Issuer, RecoveryTlsReq, TlsCertReq};
use pw_identity::Traits;
use pw_test_support::{transport_context, TestResult};
use std::sync::Arc;
use std::time::Duration;

const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";

async fn authority(cluster: &str) -> TestResult<CertAuthority> {
    let backend: Arc<dyn Backend> = MemoryBackend::new();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    Ok(CertAuthority::load_or_init(
        cluster,
        Encryptor::from_master(cluster.as_bytes())?,
        backend,
        audit,
    )
    .await?)
}

fn tls_request(operation_id: &str, username: &str) -> TlsCertReq {
    TlsCertReq {
        operation_id: operation_id.into(),
        actor: "private-pki-test".into(),
        username: username.into(),
        roles: vec!["viewer".into()],
        traits: Traits::new(),
        cluster: "private-pki".into(),
        ttl: Duration::from_secs(3600),
        expires: None,
        renewable: false,
        bot_name: None,
        pinned_ip: None,
        route_to_app: None,
        route_to_database: None,
        route_to_cluster: None,
        bot_instance: None,
        generation: None,
        host_binding: None,
        mfa_verified: false,
        checks: Vec::new(),
    }
}

fn assert_mldsa87_certificate(cert_pem: &str) -> TestResult {
    let der = pem_to_der(cert_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)?;
    let subject_algorithm = &cert.tbs_certificate.subject_pki.algorithm;
    assert_eq!(subject_algorithm.algorithm.to_id_string(), ML_DSA_87_OID);
    assert!(subject_algorithm.parameters.is_none());
    assert_eq!(cert.signature_algorithm.algorithm.to_id_string(), ML_DSA_87_OID);
    assert!(cert.signature_algorithm.parameters.is_none());
    Ok(())
}

#[tokio::test]
async fn generated_private_root_and_leaves_use_parameterless_ml_dsa_87() -> TestResult {
    let ca = authority("private-pki").await?;
    let roots = ca.ca_certs(CaType::Tls).await?;
    assert!(!roots.is_empty(), "production TLS authority returned no roots");
    for root in roots {
        assert_mldsa87_certificate(&root)?;
    }

    let leaf = ca
        .issue_tls(tls_request("private-leaf", "pathway.test"))
        .await?;
    assert_mldsa87_certificate(&leaf.cert_pem)?;

    let recovery_root = ca.recovery_anchor().await?;
    assert_mldsa87_certificate(&recovery_root)?;
    let recovery_leaf = ca
        .issue_recovery_tls(RecoveryTlsReq {
            operation_id: "private-recovery-leaf".into(),
            actor: "private-pki-test".into(),
            name: "pathway.test".into(),
            dns_names: vec!["pathway.test".into()],
            ttl: Duration::from_secs(3600),
            checks: Vec::new(),
        })
        .await?;
    assert_mldsa87_certificate(&recovery_leaf.cert_pem)?;
    Ok(())
}

#[tokio::test]
async fn production_tls_configs_negotiate_mtls_and_reject_untrusted_peer() -> TestResult {
    let ca = authority("private-pki-mtls").await?;
    let roots = ca.ca_certs(CaType::Tls).await?;
    let server = ca
        .issue_tls(tls_request("private-server", "pathway.test"))
        .await?;
    let client = ca
        .issue_tls(tls_request("private-client", "pathway.test"))
        .await?;

    let server_config = pw_tls::server_config(&server.cert_pem, &server.key_pem, &roots, &[b"pw"])?;
    let client_config = pw_tls::client_config(
        &roots,
        Some((&client.cert_pem, &client.key_pem)),
        &[b"pw"],
    )?;
    transport_context(server_config, client_config, "pathway.test", None).await?;

    let other_ca = authority("other-private-pki").await?;
    let untrusted_client = other_ca
        .issue_tls(tls_request("other-client", "pathway.test"))
        .await?;
    let server_config = pw_tls::server_config(&server.cert_pem, &server.key_pem, &roots, &[b"pw"])?;
    let client_config = pw_tls::client_config(
        &roots,
        Some((&untrusted_client.cert_pem, &untrusted_client.key_pem)),
        &[b"pw"],
    )?;
    assert!(transport_context(server_config, client_config, "pathway.test", None)
        .await
        .is_err());
    Ok(())
}

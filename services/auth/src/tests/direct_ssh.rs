use super::*;
use pw_ca::SshUserReq;
use pw_credentials::direct_ssh_identity;
use pw_test_support::{required, TestResult};
use std::time::Duration;

#[tokio::test]
async fn direct_ssh_identity_requires_accepted_signed_derivation() -> TestResult {
    let (state, ca) = build().await?;
    let source = ssh_source(
        &ca,
        "alice",
        vec!["viewer".into()],
        Some(vec!["alice".into()]),
    )
    .await?;
    let source_context = required(source.auth_context().cloned(), "source auth context")?;
    let pair = state
        .credentials
        .bind(&source_context)?
        .derive_ssh_user(SshUserReq {
            operation_id: "direct-ssh-identity".into(),
            actor: "alice".into(),
            username: "alice".into(),
            principals: vec!["alice".into()],
            ttl: Duration::from_secs(300),
            expires: None,
            checks: Vec::new(),
        })
        .await?;
    let signed = ssh_key::Certificate::from_openssh(&pair.cert_pem)?;
    let extension = required(
        signed
            .extensions()
            .get(pw_identity::ssh::AUTHORITY_EXTENSION),
        "signed authority",
    )?;
    let checks: Vec<pw_backend::Condition> = serde_json::from_str(extension)?;

    let identity = direct_ssh_identity(&state.backend, &state.audit, "alice", &checks).await?;
    assert_eq!(identity.username, "alice");
    assert!(
        direct_ssh_identity(&state.backend, &state.audit, "bob", &checks)
            .await
            .is_err()
    );
    Ok(())
}

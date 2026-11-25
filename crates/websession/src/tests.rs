mod harness;
mod resilience;
use super::*;
use async_trait::async_trait;
use pw_audit::{BackendLog, Log};
use pw_backend::{
    authority::{AdmissionChecks, AuthorityStatus, AuthorityWatch},
    Backend, Condition, Item, MemoryBackend,
};
use pw_ca::{CertAuthority, Encryptor, Issuer};
use pw_errs::{Error, Result};
use pw_identity::{Identity, Traits};
use pw_locks::{BackendLockStore, Lock, LockStore};
use pw_test_support::TestResult;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FixtureDecision {
    identity: Identity,
    connector_id: String,
    expires_at: SystemTime,
    administrative: bool,
}

struct FixturePolicy {
    backend: Arc<dyn Backend>,
    configuration: &'static str,
    status: AuthorityStatus,
    monitor: tokio::task::JoinHandle<()>,
}
impl FixturePolicy {
    async fn new(backend: Arc<dyn Backend>, configuration: &'static str) -> Result<Self> {
        let status = AuthorityStatus::default();
        let (mut watch, _) = AuthorityWatch::open(
            backend.clone(),
            "/session_policy/",
            status.clone(),
            Vec::new(),
        )
        .await?;
        watch.applied()?;
        let monitor = tokio::spawn(async move {
            loop {
                match watch.next().await {
                    Ok(_) if watch.applied().is_ok() => {}
                    _ => break,
                }
            }
        });
        let policy = Self {
            backend,
            configuration,
            status,
            monitor,
        };
        policy.status.wait_ready().await?;
        Ok(policy)
    }
}
impl Drop for FixturePolicy {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}
#[async_trait]
impl SessionPolicy for FixturePolicy {
    fn configuration(&self) -> Result<Vec<u8>> {
        Ok(self.configuration.as_bytes().to_vec())
    }
    async fn resolve(&self, context: &AuthContext, now: SystemTime) -> Result<SessionDecision> {
        if context.source_binding().is_empty() || context.authentication_methods().is_empty() {
            return Err(Error::access_denied("incomplete source authentication"));
        }
        let key = format!("/session_policy/{}", context.identity().username);
        let row = self
            .backend
            .get(&key)
            .await
            .map_err(|_| Error::access_denied("policy subject unavailable"))?;
        let configured: FixtureDecision = serde_json::from_slice(&row.value)
            .map_err(|_| Error::internal("invalid policy fixture row"))?;
        let checks = AdmissionChecks::new(
            vec![Condition::Revision {
                key: row.key,
                revision: row.revision,
            }],
            self.status.lease()?,
        );
        let configured = SessionDecision {
            identity: configured.identity,
            connector_id: configured.connector_id,
            expires_at: configured.expires_at,
            administrative: configured.administrative,
            checks,
        };
        if configured.identity.username != context.identity().username
            || configured.connector_id != context.connector_id()
            || configured.expires_at <= now
        {
            return Err(Error::access_denied("authoritative policy denied session"));
        }
        Ok(configured)
    }
}

fn identity(username: &str, roles: &[&str]) -> Identity {
    Identity {
        username: username.into(),
        roles: roles.iter().map(|r| (*r).into()).collect(),
        traits: Traits::new(),
        mfa_verified: false,
    }
}

async fn manager() -> TestResult<Manager> {
    manager_with_backend(MemoryBackend::new()).await
}

async fn manager_with_backend(backend: Arc<dyn Backend>) -> TestResult<Manager> {
    let backend_dyn: Arc<dyn Backend> = backend.clone();
    let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
    let issuer: Arc<dyn Issuer> = Arc::new(
        CertAuthority::load_or_init(
            "test-cluster",
            Encryptor::from_master(b"websession-test")?,
            backend.clone(),
            audit.clone(),
        )
        .await?,
    );
    let expiry = SystemTime::now() + Duration::from_secs(7200);
    for (user, roles) in [("alice", vec!["viewer"]), ("bob", vec!["viewer"])] {
        let decision = FixtureDecision {
            identity: identity(user, &roles),
            connector_id: "fixture".into(),
            expires_at: expiry,
            administrative: false,
        };
        backend
            .put(Item::new(
                format!("/session_policy/{user}"),
                serde_json::to_vec(&decision)?,
            ))
            .await?;
    }
    let policy = FixturePolicy::new(backend_dyn, "fixture-policy-v1").await?;
    let manager = Manager::new(backend, issuer, "test-cluster", audit, Arc::new(policy))?;
    manager.activate_remediation(None).await?;
    Ok(manager)
}

fn login(user: &str, roles: &[&str], op: &str, expiry: SystemTime) -> CompletedLogin {
    CompletedLogin {
        identity: identity(user, roles),
        connector_id: "fixture".into(),
        connector_revision: None,
        authentication_methods: vec!["password".into()],
        oidc_subject_binding: None,
        saml_subject_binding: None,
        saml_logout: None,
        source_binding: format!("fixture:{user}"),
        source_ip: None,
        credential_expires_at: expiry,
        flow_id: op.into(),
        checks: vec![Condition::Present {
            key: format!("/session_policy/{user}"),
        }],
        login_token_id: None,
    }
}

async fn issue(
    m: &Manager,
    op: &str,
    user: &str,
    roles: &[&str],
    expiry: SystemTime,
) -> TestResult<(String, Session)> {
    let ctx = m.complete_login(op, login(user, roles, op, expiry)).await?;
    Ok(m.issue(op, &ctx).await?)
}

#[tokio::test]
async fn issue_then_validate_returns_session() -> TestResult {
    let m = manager().await?;
    let (token, session) = issue(
        &m,
        "issue-1",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let result = m.validate(&token).await?;
    assert_eq!(result.session.id, session.id);
    assert_eq!(result.session.context.identity.username, "alice");
    Ok(())
}

#[tokio::test]
async fn sqlite_login_preserves_exact_durable_session_expiry() -> TestResult {
    let backend = pw_backend_sqlite::SqliteBackend::memory().await?;
    let m = manager_with_backend(backend.clone()).await?;
    let seconds = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        + 30;
    let expiry = std::time::UNIX_EPOCH + Duration::new(seconds, 123_456_789);
    let expected = std::time::UNIX_EPOCH + Duration::new(seconds, 123_000_000);
    let (token, session) = issue(&m, "sqlite-login", "alice", &["viewer"], expiry).await?;
    let item = backend.get(&session_key(&session.id)).await?;
    let stored: Session = serde_json::from_slice(&item.value)?;
    assert_eq!(item.expires, Some(expected));
    assert_eq!(stored.context.expires_at, expected);
    assert_eq!(stored.context.identity.username, "alice");
    let validated = m.validate(&token).await?;
    assert_eq!(validated.session.id, session.id);
    assert_eq!(validated.session.context.identity.username, "alice");
    Ok(())
}

#[tokio::test]
async fn audited_lock_from_replica_invalidates_existing_subject_sessions() -> TestResult {
    let m1 = manager().await?;
    let m2 = Manager::new(
        m1.backend.clone(),
        m1.issuer.clone(),
        m1.cluster.clone(),
        m1.audit.clone(),
        m1.policy.clone(),
    )?;
    let (token, _) = issue(
        &m1,
        "lock-replica-issue",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    assert!(m2.validate(&token).await.is_ok());

    let locks = BackendLockStore::new(m1.backend.clone()).await?;
    let intent = AuditIntent::new(
        AuditEvent::new("lock.created").for_operation("lock-replica-create", "commit"),
        Vec::new(),
        None,
    );
    locks
        .create_audited(Lock::new("alice", "incident"), m1.audit.clone(), intent)
        .await?;
    assert!(matches!(
        m2.validate(&token).await,
        Err(Error::Unauthenticated(_)) | Err(Error::AccessDenied(_))
    ));

    let unlock = AuditIntent::new(
        AuditEvent::new("lock.deleted").for_operation("lock-replica-delete", "commit"),
        Vec::new(),
        None,
    );
    locks
        .delete_audited("alice", m1.audit.clone(), unlock)
        .await?;
    assert!(matches!(
        m2.validate(&token).await,
        Err(Error::Unauthenticated(_)) | Err(Error::AccessDenied(_))
    ));
    let (fresh, _) = issue(
        &m2,
        "lock-replica-fresh",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    assert!(m1.validate(&fresh).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn source_bound_one_use_grant_replay_is_rejected() -> TestResult {
    let m = manager().await?;
    let op = "grant-replay";
    let login = login(
        "alice",
        &["viewer"],
        op,
        SystemTime::now() + Duration::from_secs(3600),
    );
    let accepted = m.complete_login(op, login).await?;
    let handle = accepted
        .grant_id()
        .ok_or_else(|| Error::internal("missing accepted grant"))?
        .to_owned();
    let context = m.redeem_grant(&handle, "fixture:alice").await?;
    m.issue(op, &context).await?;
    assert!(m.redeem_grant(&handle, "fixture:alice").await.is_err());
    assert!(m.redeem_grant(&handle, "fixture:bob").await.is_err());
    Ok(())
}

#[tokio::test]
async fn revoked_session_fails_validation_even_with_valid_jwt() -> TestResult {
    let m = manager().await?;
    let (token, session) = issue(
        &m,
        "revoke-1",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let ctx = m.validate(&token).await?.context;
    m.revoke(&ctx, &session.id).await?;
    assert!(matches!(
        m.validate(&token).await,
        Err(Error::Unauthenticated(_))
    ));
    Ok(())
}

#[tokio::test]
async fn credential_origin_tracks_current_accepted_session() -> TestResult {
    let m = manager().await?;
    let (token, session) = issue(
        &m,
        "origin-1",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let context = m.validate(&token).await?.context;
    let origin = m.credential_origin(&context).await?;
    assert_eq!(origin.operation_id, session.release_ref.operation_id);
    assert_eq!(origin.session_id, session.id);
    assert!(origin.expires_at <= context.expires_at());
    Ok(())
}

#[tokio::test]
async fn credential_origin_rejects_revoked_or_one_use_context() -> TestResult {
    let m = manager().await?;
    let (token, session) = issue(
        &m,
        "origin-revoked",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let context = m.validate(&token).await?.context;
    m.revoke(&context, &session.id).await?;
    assert!(m.credential_origin(&context).await.is_err());

    let grant = m
        .complete_login(
            "origin-grant",
            login(
                "alice",
                &["viewer"],
                "origin-grant",
                SystemTime::now() + Duration::from_secs(3600),
            ),
        )
        .await?;
    assert!(m.credential_origin(&grant).await.is_err());
    Ok(())
}

#[tokio::test]
async fn revoke_all_clears_only_subject_sessions() -> TestResult {
    let m = manager().await?;
    let (alice_token, _) = issue(
        &m,
        "all-1",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let (bob_token, _) = issue(
        &m,
        "all-2",
        "bob",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let ctx = m.validate(&alice_token).await?.context;
    m.revoke_all(&ctx, "alice").await?;
    assert!(m.validate(&alice_token).await.is_err());
    assert!(m.validate(&bob_token).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn source_expiry_is_hard_renewal_ceiling() -> TestResult {
    let m = manager().await?;
    let source_expiry = SystemTime::now() + Duration::from_secs(2);
    let (token, session) = issue(&m, "ceiling", "alice", &["viewer"], source_expiry).await?;
    let ctx = m.validate(&token).await?.context;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(m.renew("ceiling-renew", &ctx, &session.id).await.is_err());
    assert!(m.validate(&token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn tampered_and_foreign_tokens_are_rejected() -> TestResult {
    let m = manager().await?;
    let (token, _) = issue(
        &m,
        "tamper",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    assert!(m.validate(&(token.clone() + "x")).await.is_err());
    let other = manager().await?;
    assert!(other.validate(&token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn policy_row_removal_denies_new_login() -> TestResult {
    let m = manager().await?;
    m.backend.delete("/session_policy/alice").await?;
    assert!(m
        .complete_login(
            "policy-deny",
            login(
                "alice",
                &["viewer"],
                "policy-deny",
                SystemTime::now() + Duration::from_secs(3600)
            )
        )
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn policy_refresh_attenuates_existing_sessions_and_renews_current_guards() -> TestResult {
    let m = manager().await?;
    let (token, issued) = issue(
        &m,
        "policy-refresh",
        "alice",
        &["viewer"],
        SystemTime::now() + Duration::from_secs(3600),
    )
    .await?;
    let row = m.backend.get("/session_policy/alice").await?;
    let mut policy: FixtureDecision = serde_json::from_slice(&row.value)?;
    policy.identity.roles.push("admin".into());
    policy.administrative = true;
    policy.expires_at = SystemTime::now() + Duration::from_secs(300);
    m.backend
        .put(Item::new(row.key, serde_json::to_vec(&policy)?))
        .await?;

    let current = m.validate(&token).await?;
    assert_eq!(current.context.identity().roles, vec!["viewer"]);
    assert_eq!(current.context.expires_at(), policy.expires_at);
    let (renewed_token, _) = m
        .renew("policy-refresh-renew", &current.context, &issued.id)
        .await?;
    let renewed = m.validate(&renewed_token).await?;
    assert_eq!(renewed.context.identity().roles, vec!["viewer"]);
    assert!(renewed.context.expires_at() <= policy.expires_at);
    assert!(m.validate(&token).await.is_err());
    m.backend.delete("/session_policy/alice").await?;
    assert!(m.validate(&renewed_token).await.is_err());
    Ok(())
}

#[tokio::test]
async fn accepted_device_login_fulfills_once_and_returns_ca_credentials() -> TestResult {
    let m = manager().await?;
    let client_key = rcgen::KeyPair::generate()?;
    let client_csr = rcgen::CertificateParams::default()
        .serialize_request(&client_key)?
        .pem()?;
    let pending = m
        .device_logins
        .create_for_with_return_and_csr(Some("fixture".into()), None, None, Some(client_csr))
        .await?;
    let op = "device-accepted";
    let callback = SystemTime::now();
    let after_window = callback + Duration::from_secs(120);
    let mut completed = login(
        "alice",
        &["viewer"],
        op,
        callback + Duration::from_secs(3600),
    );
    let cap = completed.credential_expires_at;
    completed.identity.traits.insert("department".into(), vec!["engineering".into()]);
    let row = m.backend.get("/session_policy/alice").await?;
    let mut policy: FixtureDecision = serde_json::from_slice(&row.value)?;
    policy.identity.traits = completed.identity.traits.clone();
    m.backend.put(Item::new(row.key, serde_json::to_vec(&policy)?)).await?;
    completed.login_token_id = Some(pending.token_id.clone());
    let mut wrong = login(
        "alice",
        &["viewer"],
        "wrong-selection",
        completed.credential_expires_at,
    );
    wrong.connector_id = "local".into();
    wrong.login_token_id = Some(pending.token_id.clone());
    assert!(m.complete_login("wrong-selection", wrong).await.is_err());
    let context = m.complete_login(op, completed).await?;
    let (token, session) = m.issue(op, &context).await?;
    let issued = m.validate(&token).await?;
    assert!(issued.context.expires_at() > std::time::UNIX_EPOCH + Duration::from_secs(pending.expires_at));
    assert!(issued.context.expires_at() <= cap);
    assert!(session.context.expires_at > after_window);
    assert!(m
        .device_logins
        .poll(&pending.token_id, &pending.token_id)
        .await
        .is_err());
    let fulfilled = m
        .device_logins
        .poll_with_clock(&pending.token_id, &pending.poll_secret, || after_window)
        .await?;
    assert_eq!(fulfilled.status, "fulfilled");
    assert!(fulfilled.key_pem.is_none(), "PoP delivery must not contain a private key");
    let cert = fulfilled
        .cert_pem
        .ok_or_else(|| Error::internal("missing device certificate"))?;
    let cert_der = pw_ca::pem_to_der(&cert)?;
    let certificate = pw_identity::parse_cert_der(&cert_der)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der)?;
    assert_eq!(parsed.tbs_certificate.subject_pki.raw, client_key.public_key_der().as_slice());
    assert!(
        certificate.not_after
            > std::time::UNIX_EPOCH + Duration::from_secs(pending.expires_at),
        "certificate lifetime must outlive device delivery deadline"
    );
    let trust = fulfilled
        .trust
        .ok_or_else(|| Error::internal("missing device enrollment"))?;
    let view = trust.live_view("test-cluster", SystemTime::now())?;
    let transport = pw_identity::TransportContext::from_verified_der(
        &pw_ca::pem_to_der(&cert)?,
        view.public_keys(),
        None,
    )?;
    let context = transport
        .auth_context()
        .ok_or_else(|| Error::internal("device credential has no verified authority"))?;
    assert_eq!(context.identity().username, "alice");
    assert_eq!(context.identity().roles, vec!["viewer"]);
    assert!(certificate.not_after <= cap);
    let (renewed, _) = m.renew("device-renew", &issued.context, &session.id).await?;
    let renewed = m.validate(&renewed).await?;
    assert_eq!(context.identity().traits["department"], ["engineering"]);
    assert_eq!(context.identity().traits, renewed.context.identity().traits);
    assert!(renewed.context.expires_at() <= cap);
    assert!(m
        .device_logins
        .poll(&pending.token_id, &pending.poll_secret)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn native_origins_are_distinct_and_revocation_is_independent() -> TestResult {
    let m = manager().await?;
    let mut issued = Vec::new();
    for (op, federated) in [("native-origin-a", true), ("native-origin-b", true), ("unbound", false)] {
        let key = rcgen::KeyPair::generate()?;
        let csr = rcgen::CertificateParams::default()
            .serialize_request(&key)?
            .pem()?;
        let pending = m
            .device_logins
            .create_for_with_return_and_csr(
                Some("fixture".into()),
                None,
                None,
                Some(csr),
            )
            .await?;
        let mut completed = login(
            "alice",
            &["viewer"],
            op,
            SystemTime::now() + Duration::from_secs(3600),
        );
        if federated {
            completed.connector_revision = Some(7);
            completed.oidc_subject_binding = Some("issuer-1|alice-subject".into());
        }
        completed.login_token_id = Some(pending.token_id.clone());
        let context = m.complete_login(op, completed).await?;
        let (token, session) = m.issue(op, &context).await?;
        let delivered = m
            .device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?;
        let cert = delivered
            .cert_pem
            .ok_or_else(|| Error::internal("missing native certificate"))?;
        let der = pw_ca::pem_to_der(&cert)?;
        let trust = delivered
            .trust
            .ok_or_else(|| Error::internal("missing native trust"))?;
        let view = trust.live_view("test-cluster", SystemTime::now())?;
        let transport =
            pw_identity::TransportContext::from_verified_der(&der, view.public_keys(), None)?;
        let tls_context = transport
            .auth_context()
            .ok_or_else(|| Error::internal("missing verified native transport"))?
            .clone();
        let resolved = pw_identity::grants::resolve_native_origin(&m.backend, &m.audit, &tls_context).await;
        if !federated {
            assert!(matches!(resolved, Err(Error::Unauthenticated(_))));
            continue;
        }
        let origin = resolved?;
        assert_eq!(origin.session_id, session.id);
        issued.push((token, session, tls_context, origin));
    }
    let [(a_token, a_session, a_tls, a), (_, _, b_tls, b)] = issued.as_slice() else {
        return Err(Error::internal("missing issued sessions").into());
    };
    assert_ne!(a.fingerprint, b.fingerprint);
    let caller = m.validate(a_token).await?.context;
    m.revoke(&caller, &a_session.id).await?;
    assert!(m.backend.watermark(&a.fences).await.is_err());
    assert!(
        pw_identity::grants::resolve_native_origin(&m.backend, &m.audit, a_tls)
            .await
            .is_err()
    );
    let surviving =
        pw_identity::grants::resolve_native_origin(&m.backend, &m.audit, b_tls).await?;
    assert_eq!(surviving.fingerprint, b.fingerprint);
    m.backend.watermark(&surviving.fences).await?;
    Ok(())
}

#[tokio::test]
async fn pending_device_poll_rejects_at_delivery_deadline() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create_for(Some("fixture".into())).await?;
    let until = SystemTime::UNIX_EPOCH + Duration::from_secs(pending.expires_at);
    let poll = |at| m.device_logins.poll_with_clock(&pending.token_id, &pending.poll_secret, move || at);
    assert_eq!(poll(until - Duration::from_secs(1)).await?.status, "pending");
    assert!(matches!(poll(until).await, Err(Error::Unauthenticated(_))));
    Ok(())
}

#[tokio::test]
async fn device_login_wrong_source_and_replayed_grant_never_deliver_credentials() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create().await?;
    let op = "device-source";
    let mut completed = login(
        "alice",
        &["viewer"],
        op,
        SystemTime::now() + Duration::from_secs(3600),
    );
    completed.login_token_id = Some(pending.token_id.clone());
    let context = m.complete_login(op, completed).await?;
    let grant = context
        .grant_id()
        .ok_or_else(|| Error::internal("missing grant"))?
        .to_owned();
    assert!(m.redeem_grant(&grant, "fixture:bob").await.is_err());
    assert_eq!(
        m.device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?
            .status,
        "pending"
    );
    let verified = m.redeem_grant(&grant, "fixture:alice").await?;
    m.issue(op, &verified).await?;
    assert!(m.redeem_grant(&grant, "fixture:alice").await.is_err());
    assert_eq!(
        m.device_logins
            .poll(&pending.token_id, &pending.poll_secret)
            .await?
            .status,
        "fulfilled"
    );
    assert!(m
        .device_logins
        .poll(&pending.token_id, &pending.poll_secret)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn copied_fulfilled_device_row_cannot_be_delivered() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create().await?;
    let op = "device-copy";
    let mut completed = login(
        "alice",
        &["viewer"],
        op,
        SystemTime::now() + Duration::from_secs(3600),
    );
    completed.login_token_id = Some(pending.token_id.clone());
    let context = m.complete_login(op, completed).await?;
    let (token, _) = m.issue(op, &context).await?;
    assert!(m.validate(&token).await.is_ok());
    let original = m
        .backend
        .get(&format!("/web_login_tokens/{}", pending.token_id))
        .await?;
    let other = m.device_logins.create().await?;
    let copied_id = &other.token_id;
    m.backend
        .put(
            Item::new(format!("/web_login_tokens/{copied_id}"), original.value)
                .with_expiry(SystemTime::now() + Duration::from_secs(300)),
        )
        .await?;
    assert!(m
        .device_logins
        .poll(copied_id, &other.poll_secret)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn policy_deactivation_after_fulfillment_denies_device_poll() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create().await?;
    let op = "device-policy-revoke";
    let mut completed = login(
        "alice",
        &["viewer"],
        op,
        SystemTime::now() + Duration::from_secs(3600),
    );
    completed.login_token_id = Some(pending.token_id.clone());
    let context = m.complete_login(op, completed).await?;
    let (token, _) = m.issue(op, &context).await?;
    assert!(m.validate(&token).await.is_ok());
    m.backend.delete("/session_policy/alice").await?;
    assert!(m
        .device_logins
        .poll(&pending.token_id, &pending.poll_secret)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn expired_source_cannot_release_device_credentials() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create().await?;
    let op = "device-expiry";
    let expires = SystemTime::now() + Duration::from_secs(60);
    let mut completed = login("alice", &["viewer"], op, expires);
    completed.login_token_id = Some(pending.token_id.clone());
    let context = m.complete_login(op, completed).await?;
    let (token, _) = m.issue(op, &context).await?;
    assert!(m.validate(&token).await.is_ok());
    assert!(matches!(
        m.device_logins
            .poll_with_clock(&pending.token_id, &pending.poll_secret, || expires
                + Duration::from_secs(1))
            .await,
        Err(Error::Unauthenticated(_))
    ));
    Ok(())
}

#[tokio::test]
async fn concurrent_device_polls_have_one_secret_winner() -> TestResult {
    let m = manager().await?;
    let pending = m.device_logins.create().await?;
    let op = "device-concurrent-poll";
    let mut completed = login(
        "alice",
        &["viewer"],
        op,
        SystemTime::now() + Duration::from_secs(3600),
    );
    completed.login_token_id = Some(pending.token_id.clone());
    let context = m.complete_login(op, completed).await?;
    let (token, _) = m.issue(op, &context).await?;
    assert!(m.validate(&token).await.is_ok());
    let (left, right) = tokio::join!(
        m.device_logins
            .poll(&pending.token_id, &pending.poll_secret),
        m.device_logins
            .poll(&pending.token_id, &pending.poll_secret)
    );
    let successes = [left.as_ref(), right.as_ref()]
        .into_iter()
        .filter(|result| result.is_ok())
        .count();
    assert_eq!(successes, 1);
    let fulfilled = left.or(right).map_err(|error| error)?;
    assert_eq!(fulfilled.status, "fulfilled");
    assert!(fulfilled
        .key_pem
        .as_deref()
        .is_some_and(|key| !key.is_empty()));
    Ok(())
}

#[tokio::test]
async fn policy_replacement_fences_old_sessions_preparations_and_device_delivery() -> TestResult {
    let old = manager().await?;
    let expires = SystemTime::now() + Duration::from_secs(3600);
    let (token, _) = issue(&old, "configuration-session", "alice", &["viewer"], expires).await?;
    let pending = old.device_logins.create().await?;
    let mut device_login = login("alice", &["viewer"], "configuration-device", expires);
    device_login.login_token_id = Some(pending.token_id.clone());
    let device_context = old
        .complete_login("configuration-device", device_login)
        .await?;
    old.issue("configuration-device", &device_context).await?;

    let faults = resilience::PhaseFaultLog::new(old.audit.clone());
    let interrupted = Manager::new(
        old.backend.clone(),
        old.issuer.clone(),
        &old.cluster,
        faults.clone(),
        old.policy.clone(),
    )?;
    let prepared = interrupted
        .complete_login(
            "configuration-prepared",
            login("alice", &["viewer"], "configuration-prepared", expires),
        )
        .await?;
    faults.fail_once("session.outcome");
    assert!(interrupted
        .issue("configuration-prepared", &prepared)
        .await
        .is_err());
    assert!(interrupted
        .load_preparation("configuration-prepared")
        .await?
        .is_some());

    let replacement_policy = FixturePolicy::new(old.backend.clone(), "fixture-policy-v2").await?;
    let replacement = Manager::new(
        old.backend.clone(),
        old.issuer.clone(),
        &old.cluster,
        old.audit.clone(),
        Arc::new(replacement_policy),
    )?;
    assert!(replacement.activate_remediation(None).await.is_err());
    assert!(replacement
        .activate_remediation(Some("wrong-fingerprint"))
        .await
        .is_err());
    assert!(old.validate(&token).await.is_ok());
    replacement
        .activate_remediation(Some(&old.configuration_fingerprint))
        .await?;

    assert!(old.activate_remediation(None).await.is_err());
    assert!(old
        .activate_remediation(Some(&old.configuration_fingerprint))
        .await
        .is_err());
    assert!(old.validate(&token).await.is_err());
    assert!(replacement.validate(&token).await.is_err());
    assert!(interrupted
        .issue("configuration-prepared", &prepared)
        .await
        .is_err());
    assert!(replacement
        .issue("configuration-prepared", &prepared)
        .await
        .is_err());
    assert!(old
        .device_logins
        .poll(&pending.token_id, &pending.poll_secret)
        .await
        .is_err());
    assert!(replacement
        .device_logins
        .poll(&pending.token_id, &pending.poll_secret)
        .await
        .is_err());
    assert!(old
        .complete_login(
            "stale-configuration",
            login("alice", &["viewer"], "stale-configuration", expires)
        )
        .await
        .is_err());
    let (fresh, _) = issue(
        &replacement,
        "replacement-session",
        "alice",
        &["viewer"],
        expires,
    )
    .await?;
    assert!(replacement.validate(&fresh).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn session_administration_rejects_other_subject_and_login_grants() -> TestResult {
    let m = manager().await?;
    let expires = SystemTime::now() + Duration::from_secs(3600);
    let (alice_token, alice) = issue(&m, "scope-alice", "alice", &["viewer"], expires).await?;
    let (bob_token, bob) = issue(&m, "scope-bob", "bob", &["viewer"], expires).await?;
    let caller = m.validate(&alice_token).await?.context;
    assert_eq!(m.get_by_id(&caller, &alice.id).await?.id, alice.id);
    assert!(m.get_by_id(&caller, &bob.id).await.is_err());
    assert!(m.revoke(&caller, &bob.id).await.is_err());
    assert!(m.revoke_all(&caller, "bob").await.is_err());
    assert!(m.renew("scope-renew-bob", &caller, &bob.id).await.is_err());
    let grant = m
        .complete_login(
            "scope-grant",
            login("alice", &["viewer"], "scope-grant", expires),
        )
        .await?;
    assert!(m.get_by_id(&grant, &alice.id).await.is_err());
    assert!(m.revoke(&grant, &alice.id).await.is_err());
    assert!(m.validate(&alice_token).await.is_ok());
    assert!(m.validate(&bob_token).await.is_ok());
    Ok(())
}

//! Backend-backed, one-use authentication flow grants and session reconstruction.
use crate::{AuthContext, Identity};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};

const PREFIX: &str = "/identity/grants/";
const OP_PREFIX: &str = "/identity/grant-operations/";
const SESSION_PREFIX: &str = "/web_sessions/";
const MAX_LIFETIME: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcceptedContextFacts {
    #[serde(flatten)]
    pub identity: Identity,
    pub connector_id: String,
    #[serde(default)]
    pub connector_revision: Option<u64>,
    pub authentication_methods: Vec<String>,
    pub source_binding: String,
    pub source_ip: Option<IpAddr>,
    /// Verified SAML logout material; never accepted from browser input.
    #[serde(default)]
    pub saml_logout: Option<crate::SamlLogoutContext>,
    /// Collision-resistant binding to the verified upstream OIDC subject.
    #[serde(default)]
    pub oidc_subject_binding: Option<String>,
    /// Collision-resistant binding to the verified upstream SAML subject.
    #[serde(default)]
    pub saml_subject_binding: Option<String>,
    /// Absolute expiry of the source credential, never the grant redemption deadline.
    pub expires_at: SystemTime,
    pub flow_id: String,
    pub grant_id: Option<String>,
}

/// A missing discriminator is the pre-parity layout: its persisted source deadline
/// remains authoritative. Never recalculate either layout against current connector policy.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DeadlineVersion {
    #[default]
    Legacy,
    AbsoluteSourceV1,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantRecord {
    #[serde(default)]
    deadline_version: DeadlineVersion,
    pub context: AcceptedContextFacts,
    /// Absolute deadline by which this grant may be redeemed.
    pub expires_at: SystemTime,
    pub source_checks: Vec<Condition>,
    pub login_token_id: Option<String>,
    pub release_ref: ReleaseRef,
}

#[derive(Debug, Clone)]
pub struct AcceptedGrant {
    pub record: GrantRecord,
    pub check: Condition,
    pub context: AuthContext,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OperationGrant {
    handle: String,
    fingerprint: String,
    release_ref: ReleaseRef,
}

#[derive(Debug, Clone)]
pub struct AcceptedSessionContext {
    pub context: AuthContext,
    pub item: Item,
}

/// Accepted native-client origin bound to one issued leaf certificate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeOriginRecord {
    pub fingerprint: String,
    pub identity: Identity,
    pub session_id: String,
    pub operation_id: String,
    pub connector_id: String,
    pub connector_revision: Option<u64>,
    pub provider_subject: String,
    pub release_ref: ReleaseRef,
    pub expires_at: SystemTime,
    #[serde(skip)]
    pub fences: Vec<Condition>,
}
pub fn native_origin_key(fingerprint: &str) -> String {
    format!("/identity/native-origins/{fingerprint}")
}

/// Resolve a native origin only from a verified transport certificate.
pub async fn resolve_native_origin(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    transport: &AuthContext,
) -> Result<NativeOriginRecord> {
    let fingerprint = transport
        .certificate_fingerprint()
        .ok_or_else(|| Error::unauthenticated("native certificate origin required"))?;
    let item = backend
        .get(&native_origin_key(fingerprint))
        .await
        .map_err(|error| match error {
            Error::NotFound(_) => Error::unauthenticated("native certificate origin unavailable"),
            other => other,
        })?;
    let mut origin: NativeOriginRecord = serde_json::from_slice(&item.value)
        .map_err(|_| Error::unauthenticated("invalid native certificate origin"))?;
    let accepted = read_session_context(backend, audit, &origin.session_id).await?;
    let session_revision = accepted.item.revision.clone();
    let session_context = accepted.context;
    let now = SystemTime::now();
    if origin.fingerprint != fingerprint
        || item.revision != session_revision
        || origin.connector_revision.is_none()
        || origin.identity != *session_context.identity()
        || origin.connector_id != session_context.connector_id()
        || origin.connector_revision != session_context.connector_revision()
        || origin.provider_subject
            != session_context
                .federated_subject_binding()
                .ok_or_else(|| Error::unauthenticated("native provider subject unavailable"))?
        || origin.operation_id != session_context.flow_id()
        || origin.release_ref.phase != "session.outcome"
        || origin.release_ref.operation_id != session_context.flow_id()
        || origin.expires_at > session_context.expires_at()
        || item.expires != Some(origin.expires_at)
        || now >= origin.expires_at
        || now >= session_context.expires_at()
        || transport.identity() != session_context.identity()
    {
        return Err(Error::unauthenticated("native certificate origin mismatch"));
    }
    origin.fences = vec![
        Condition::Revision {
            key: item.key,
            revision: item.revision,
        },
        Condition::Revision {
            key: format!("{SESSION_PREFIX}{}", origin.session_id),
            revision: session_revision,
        },
    ];
    Ok(origin)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionEnvelope {
    id: String,
    #[serde(flatten)]
    context: AcceptedContextFacts,
    source_context: AcceptedContextFacts,
    release_ref: ReleaseRef,
}

fn grant_key(handle: &str) -> String {
    format!("{PREFIX}{handle}")
}
pub fn grant_storage_key(handle: &str) -> String {
    grant_key(handle)
}
fn operation_key(operation: &str) -> String {
    format!(
        "{OP_PREFIX}{}",
        hex::encode(digest::digest(&digest::SHA256, operation.as_bytes()).as_ref())
    )
}
fn valid_handle(handle: &str) -> bool {
    handle.len() == 64
        && handle
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn random_handle() -> Result<String> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::internal("grant handle generation failed"))?;
    Ok(hex::encode(bytes))
}
fn fingerprint<T: Serialize>(value: &T) -> Result<String> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| Error::internal("grant fingerprint encoding failed"))?;
    Ok(hex::encode(
        digest::digest(&digest::SHA256, &bytes).as_ref(),
    ))
}
fn rejects_legacy_oidc_mfa(facts: &AcceptedContextFacts) -> bool {
    facts.oidc_subject_binding.is_none()
        && facts.identity.mfa_verified
        && facts
            .authentication_methods
            .iter()
            .any(|method| method == "oidc")
}

fn validate_scope(
    operation_id: &str,
    facts: &AcceptedContextFacts,
    checks: &[Condition],
) -> Result<()> {
    if operation_id.is_empty()
        || facts.flow_id != operation_id
        || facts.source_binding.is_empty()
        || facts.identity.username.is_empty()
        || facts.connector_id.is_empty()
        || facts.authentication_methods.is_empty()
        || checks.is_empty()
        || facts.expires_at <= SystemTime::now()
        || facts.oidc_subject_binding.as_deref() == Some("")
        || facts.saml_subject_binding.as_deref() == Some("")
        || rejects_legacy_oidc_mfa(facts)
    {
        return Err(Error::bad_parameter("grant scope is incomplete"));
    }
    Ok(())
}

/// Verify guards against authoritative live backend state.
pub async fn verify_conditions(backend: &Arc<dyn Backend>, checks: &[Condition]) -> Result<()> {
    for check in checks {
        match check {
            Condition::Absent { key } => match backend.get(key).await {
                Ok(_) => return Err(Error::access_denied("guard is no longer absent")),
                Err(Error::NotFound(_)) => {}
                Err(error) => return Err(error),
            },
            Condition::Present { key } => {
                backend.get(key).await?;
            }
            Condition::Revision { key, revision } => {
                let item = backend.get(key).await?;
                if item.revision != *revision {
                    return Err(Error::access_denied("guard revision changed"));
                }
            }
        }
    }
    Ok(())
}

async fn read_indexed_grant(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    item: &Item,
    operation_id: &str,
    request_fingerprint: &str,
    source_binding: &str,
) -> Result<AcceptedGrant> {
    let prior: OperationGrant = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid grant operation record"))?;
    if item.key != operation_key(operation_id)
        || !valid_handle(&prior.handle)
        || prior.release_ref.phase != "grant"
        || prior.release_ref.operation_id != operation_id
    {
        return Err(Error::access_denied("grant operation identity mismatch"));
    }
    if prior.fingerprint != request_fingerprint {
        return Err(Error::already_exists("grant operation payload conflict"));
    }
    let grant = read_grant(backend, audit, &prior.handle, source_binding).await?;
    if prior.release_ref != grant.record.release_ref
        || !matches!(&grant.check, Condition::Revision { revision, .. } if revision == &item.revision)
    {
        return Err(Error::access_denied(
            "grant operation index is not the accepted revision",
        ));
    }
    Ok(grant)
}

pub async fn create_grant(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operation_id: &str,
    facts: AcceptedContextFacts,
    checks: Vec<Condition>,
    login_token_id: Option<String>,
) -> Result<AcceptedGrant> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::bad_parameter("audit backend mismatch"));
    }
    validate_scope(operation_id, &facts, &checks)?;
    verify_conditions(backend, &checks).await?;
    let request_fingerprint = fingerprint(&(operation_id, &facts, &checks, &login_token_id))?;
    let opkey = operation_key(operation_id);
    match backend.get(&opkey).await {
        Ok(item) => {
            return read_indexed_grant(
                backend,
                audit,
                &item,
                operation_id,
                &request_fingerprint,
                &facts.source_binding,
            )
            .await
        }
        Err(Error::NotFound(_)) => {}
        Err(error) => return Err(error),
    }
    let handle = random_handle()?;
    let mut persisted_facts = facts.clone();
    persisted_facts.grant_id = Some(handle.clone());
    let now = SystemTime::now();
    let deadline = now
        .checked_add(MAX_LIFETIME)
        .ok_or_else(|| Error::internal("grant deadline overflow"))?;
    let deadline = pw_backend::canonical_expiry(deadline.min(persisted_facts.expires_at))?;
    if deadline <= now {
        return Err(Error::unauthenticated("source credential expired"));
    }
    let event = AuditEvent::new("identity.grant.accepted")
        .for_operation(operation_id, "grant")
        .with("subject", &persisted_facts.identity.username);
    let release_ref = event.release_ref();
    let record = GrantRecord {
        deadline_version: DeadlineVersion::AbsoluteSourceV1,
        context: persisted_facts.clone(),
        expires_at: deadline,
        source_checks: checks.clone(),
        login_token_id,
        release_ref: release_ref.clone(),
    };
    let op = OperationGrant {
        handle: handle.clone(),
        fingerprint: request_fingerprint.clone(),
        release_ref: release_ref.clone(),
    };
    let grant_value =
        serde_json::to_vec(&record).map_err(|_| Error::internal("grant encoding failed"))?;
    let op_value =
        serde_json::to_vec(&op).map_err(|_| Error::internal("grant operation encoding failed"))?;
    let batch = Batch {
        operation_id: format!("{operation_id}:grant"),
        checks: checks
            .iter()
            .cloned()
            .chain([
                Condition::Absent {
                    key: grant_key(&handle),
                },
                Condition::Absent { key: opkey.clone() },
            ])
            .collect(),
        writes: vec![
            Mutation::Put(Item::new(grant_key(&handle), grant_value).with_expiry(deadline)),
            Mutation::Put(Item::new(opkey, op_value)),
        ],
    };
    if let Err(error) = audit
        .commit(AuditIntent::new(event, checks, Some(deadline)), batch)
        .await
    {
        // A lost/ambiguous response is reconciled only through the durable operation index.
        match backend.get(&operation_key(operation_id)).await {
            Ok(item) => {
                return read_indexed_grant(
                    backend,
                    audit,
                    &item,
                    operation_id,
                    &request_fingerprint,
                    &facts.source_binding,
                )
                .await
            }
            Err(Error::NotFound(_)) => {
                return match error {
                    Error::Unavailable(_) | Error::Indeterminate(_) => {
                        Err(Error::indeterminate(operation_id))
                    }
                    other => Err(other),
                }
            }
            Err(error) => return Err(error),
        }
    }
    read_grant(backend, audit, &handle, &facts.source_binding).await
}
pub async fn read_grant(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    handle: &str,
    source_binding: &str,
) -> Result<AcceptedGrant> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::bad_parameter("audit backend mismatch"));
    }
    if !valid_handle(handle) || source_binding.is_empty() {
        return Err(Error::unauthenticated("invalid grant"));
    }
    let item = match backend.get(&grant_key(handle)).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Err(Error::unauthenticated("grant unavailable")),
        Err(error) => return Err(error),
    };
    let record: GrantRecord = serde_json::from_slice(&item.value)
        .map_err(|_| Error::unauthenticated("invalid grant record"))?;
    validate_scope(
        &record.release_ref.operation_id,
        &record.context,
        &record.source_checks,
    )
    .map_err(|_| Error::unauthenticated("invalid grant record"))?;
    let receipt = audit
        .check_release(&record.release_ref)
        .await
        .map_err(|error| match error {
            Error::NotFound(_) => Error::unauthenticated("grant acceptance unavailable"),
            other => other,
        })?;
    if receipt.operation_id != record.release_ref.operation_id
        || receipt.phase != "grant"
        || item.key != grant_key(handle)
        || item.expires != Some(record.expires_at)
        || record.expires_at > record.context.expires_at
        || record.context.flow_id != record.release_ref.operation_id
        || receipt.committed_revision != item.revision
        || record.context.source_binding != source_binding
        || record.context.grant_id.as_deref() != Some(handle)
        || SystemTime::now() >= record.expires_at
        || SystemTime::now() >= record.context.expires_at
    {
        return Err(Error::unauthenticated("grant is not valid for this source"));
    }
    verify_conditions(backend, &record.source_checks).await?;
    let check = Condition::Revision {
        key: item.key,
        revision: item.revision,
    };
    let context = AuthContext::from_flow(record.context.clone(), None);
    Ok(AcceptedGrant {
        record,
        check,
        context,
    })
}

pub async fn read_session_context(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    session_id: &str,
) -> Result<AcceptedSessionContext> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::bad_parameter("audit backend mismatch"));
    }
    let item = match backend.get(&format!("{SESSION_PREFIX}{session_id}")).await {
        Ok(item) => item,
        Err(Error::NotFound(_)) => return Err(Error::unauthenticated("session unavailable")),
        Err(error) => return Err(error),
    };
    let envelope: SessionEnvelope = serde_json::from_slice(&item.value)
        .map_err(|_| Error::unauthenticated("invalid session record"))?;
    let receipt =
        audit
            .check_release(&envelope.release_ref)
            .await
            .map_err(|error| match error {
                Error::NotFound(_) => Error::unauthenticated("session acceptance unavailable"),
                other => other,
            })?;
    let c = &envelope.context;
    let s = &envelope.source_context;
    let now = SystemTime::now();
    if envelope.id != session_id
        || item.key != format!("{SESSION_PREFIX}{session_id}")
        || envelope.release_ref.phase != "session.outcome"
        || receipt.operation_id != envelope.release_ref.operation_id
        || receipt.phase != "session.outcome"
        || receipt.committed_revision != item.revision
        || c.grant_id.is_some()
        || s.grant_id.is_some()
        || item.expires != Some(c.expires_at)
        || c.identity.username.is_empty()
        || s.identity.username.is_empty()
        || c.flow_id.is_empty()
        || s.flow_id.is_empty()
        || c.identity.username != s.identity.username
        || (!s.identity.mfa_verified && c.identity.mfa_verified)
        || c.connector_id != s.connector_id
        || c.connector_revision != s.connector_revision
        || c.source_binding != s.source_binding
        || c.oidc_subject_binding != s.oidc_subject_binding
        || c.saml_subject_binding != s.saml_subject_binding
        || c.source_ip != s.source_ip
        || c.flow_id != s.flow_id
        || c.expires_at > s.expires_at
        || rejects_legacy_oidc_mfa(c)
        || rejects_legacy_oidc_mfa(s)
        || now >= c.expires_at
        || now >= s.expires_at
    {
        return Err(Error::unauthenticated("invalid session binding"));
    }
    let effective = c.clone();
    let context = AuthContext::from_flow(effective, Some(s.clone()));
    Ok(AcceptedSessionContext { context, item })
}

/// Kept for callers that need an opaque nonce unrelated to grant derivation.
pub fn fresh_nonce() -> Result<String> {
    random_handle()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handles_are_random_capabilities() -> Result<()> {
        let first = random_handle()?;
        let second = random_handle()?;
        assert_eq!(first.len(), 64);
        assert_eq!(second.len(), 64);
        assert_ne!(first, second);
        assert_ne!(first, operation_key("operation"));
        Ok(())
    }

    #[test]
    fn storage_namespace_is_canonical() {
        let handle = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            grant_storage_key(handle),
            format!("/identity/grants/{handle}")
        );
        assert!(!valid_handle("../grant"));
        assert!(!valid_handle(&handle[..63]));
    }
    fn facts(flow: &str, expiry: SystemTime) -> AcceptedContextFacts {
        AcceptedContextFacts {
            identity: Identity {
                username: "alice".into(),
                ..Identity::default()
            },
            connector_id: "local".into(),
            connector_revision: None,
            authentication_methods: vec!["password".into()],
            saml_logout: None,
            oidc_subject_binding: None,
            saml_subject_binding: None,
            source_binding: "tls:test".into(),
            source_ip: None,
            expires_at: expiry,
            flow_id: flow.into(),
            grant_id: None,
        }
    }

    async fn fixture() -> Result<(
        Arc<dyn Backend>,
        Arc<dyn Log>,
        AcceptedContextFacts,
        Condition,
    )> {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(pw_audit::BackendLog::new(backend.clone()));
        let authority = backend
            .put(Item::new("/test/authority", b"ok".to_vec()))
            .await?;
        Ok((
            backend,
            audit,
            facts("test-op", SystemTime::now() + Duration::from_secs(30)),
            Condition::Revision {
                key: authority.key,
                revision: authority.revision,
            },
        ))
    }

    #[tokio::test]
    async fn retry_and_consumed_grant_never_remint() -> Result<()> {
        let (backend, audit, facts, check) = fixture().await?;
        let first = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check.clone()],
            None,
        )
        .await?;
        let second = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check.clone()],
            None,
        )
        .await?;
        assert_eq!(first.record, second.record);
        let handle = first
            .record
            .context
            .grant_id
            .clone()
            .ok_or_else(|| Error::internal("missing handle"))?;
        backend.delete(&grant_storage_key(&handle)).await?;
        assert!(
            create_grant(&backend, &audit, "test-op", facts, vec![check], None)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn source_binding_and_guard_revision_are_enforced() -> Result<()> {
        let (backend, audit, facts, check) = fixture().await?;
        let grant = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check],
            None,
        )
        .await?;
        let handle = grant
            .record
            .context
            .grant_id
            .clone()
            .ok_or_else(|| Error::internal("missing handle"))?;
        assert!(read_grant(&backend, &audit, &handle, "wrong-source")
            .await
            .is_err());
        let authority = backend.get("/test/authority").await?;
        backend
            .put(Item::new("/test/authority", b"changed".to_vec()))
            .await?;
        assert!(
            read_grant(&backend, &audit, &handle, facts.source_binding.as_str())
                .await
                .is_err()
        );
        assert_ne!(
            authority.revision,
            backend.get("/test/authority").await?.revision
        );
        Ok(())
    }
    #[tokio::test]
    async fn expired_source_cannot_create_a_grant() -> Result<()> {
        let (backend, audit, _, check) = fixture().await?;
        let expired = facts("expired-op", SystemTime::now() - Duration::from_secs(1));
        assert!(
            create_grant(&backend, &audit, "expired-op", expired, vec![check], None)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn changed_operation_payload_is_rejected() -> Result<()> {
        let (backend, audit, facts, check) = fixture().await?;
        create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check.clone()],
            None,
        )
        .await?;
        let mut changed = facts;
        changed.connector_id = "other".into();

        assert!(matches!(
            create_grant(&backend, &audit, "test-op", changed, vec![check], None).await,
            Err(Error::AlreadyExists(_))
        ));
        Ok(())
    }
    #[tokio::test]
    async fn copied_grant_receipt_cannot_authorize_a_rewritten_record() -> Result<()> {
        let (backend, audit, facts, check) = fixture().await?;
        let grant = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check],
            None,
        )
        .await?;
        let handle = grant
            .context
            .grant_id()
            .ok_or_else(|| Error::internal("missing handle"))?;
        let item = backend.get(&grant_key(handle)).await?;
        backend
            .put(Item::new(item.key, item.value).with_expiry(grant.record.expires_at))
            .await?;
        assert!(read_grant(&backend, &audit, handle, &facts.source_binding)
            .await
            .is_err());
        Ok(())
    }

    #[tokio::test]
    async fn copied_operation_index_cannot_reconcile_a_grant() -> Result<()> {
        let (backend, audit, facts, check) = fixture().await?;
        let grant = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check.clone()],
            None,
        )
        .await?;
        let index = backend.get(&operation_key("test-op")).await?;
        backend.put(Item::new(index.key, index.value)).await?;
        let handle = grant
            .context
            .grant_id()
            .ok_or_else(|| Error::internal("missing handle"))?;
        assert!(read_grant(&backend, &audit, handle, &facts.source_binding)
            .await
            .is_ok());
        assert!(
            create_grant(&backend, &audit, "test-op", facts, vec![check], None)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn redemption_deadline_is_shorter_than_source_authority() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (backend, audit, mut facts, check) = fixture().await?;
        let before = SystemTime::now();
        facts.expires_at = before + Duration::from_secs(3600);
        let grant = create_grant(
            &backend,
            &audit,
            "test-op",
            facts.clone(),
            vec![check],
            None,
        )
        .await?;
        let after = SystemTime::now();
        assert_eq!(grant.context.expires_at(), facts.expires_at);
        assert!(grant.record.expires_at <= after + MAX_LIFETIME);
        assert!(grant.record.expires_at < grant.context.expires_at());
        let mut stored = serde_json::to_value(&grant.record)?;
        let object = stored.as_object_mut().ok_or("expected grant object")?;
        object.remove("deadline_version");
        let legacy: GrantRecord = serde_json::from_value(stored.clone())?;
        assert_eq!(legacy.context.expires_at, facts.expires_at);
        assert_eq!(legacy.expires_at, grant.record.expires_at);
        stored["deadline_version"] = "unknown".into();
        assert!(serde_json::from_value::<GrantRecord>(stored).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn session_context_requires_exact_accepted_revision_and_preserves_source() -> Result<()> {
        let (backend, audit, mut source, check) = fixture().await?;
        source.identity.roles = vec!["viewer".into()];
        let mut effective = source.clone();
        effective.identity.roles.push("mapped".into());
        effective.expires_at -= Duration::from_secs(5);
        let event = AuditEvent::new("session.start").for_operation("test-op", "session.outcome");
        let envelope = SessionEnvelope {
            id: "session-test".into(),
            context: effective.clone(),
            source_context: source.clone(),
            release_ref: event.release_ref(),
        };
        let key = format!("{SESSION_PREFIX}session-test");
        let value =
            serde_json::to_vec(&envelope).map_err(|_| Error::internal("fixture encoding"))?;
        audit
            .commit(
                AuditIntent::new(event, vec![check.clone()], Some(effective.expires_at)),
                Batch {
                    operation_id: "session-test-outcome".into(),
                    checks: vec![check],
                    writes: vec![Mutation::Put(
                        Item::new(&key, value.clone()).with_expiry(effective.expires_at),
                    )],
                },
            )
            .await?;
        let accepted = read_session_context(&backend, &audit, "session-test").await?;
        assert_eq!(accepted.context.identity(), &effective.identity);
        assert_eq!(accepted.context.source_identity(), &source.identity);
        assert_eq!(accepted.context.source_expires_at(), source.expires_at);
        backend
            .put(Item::new(key, value).with_expiry(effective.expires_at))
            .await?;
        assert!(read_session_context(&backend, &audit, "session-test")
            .await
            .is_err());
        Ok(())
    }
}

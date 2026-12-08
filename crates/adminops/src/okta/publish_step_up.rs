use super::{candidate, Integration, OktaAuthority, Privilege, Projection, RevisionTarget};
use pw_audit::Log;
use pw_backend::{Backend, Condition, Item};
use pw_errs::{Error, Result};
use pw_sso::registry::{BeginLogin, CallbackInput, ProviderRegistry};
use ring::{
    digest::{digest, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "/okta/publish-step-up/";
const TTL: Duration = Duration::from_secs(300);

#[derive(Serialize, Deserialize)]
struct Stored {
    cluster: String,
    tenant: String,
    integration_id: String,
    candidate_revision: u64,
    expected_revision: u64,
    session_id: String,
    actor: String,
    connector: String,
    connector_revision: u64,
    policy_digest: [u8; 32],
    subject_binding: String,
    nonce: String,
    pkce_verifier: String,
    started_at_unix: u64,
    expires_at_unix: u64,
}

#[derive(Serialize)]
pub struct Initiation {
    pub state: String,
    pub redirect: String,
}

fn key(state: &str) -> String {
    format!(
        "{PREFIX}{}",
        hex::encode(digest(&SHA256, state.as_bytes()).as_ref())
    )
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::internal("clock before epoch"))
}
fn random_hex() -> Result<String> {
    let mut data = [0u8; 32];
    SystemRandom::new()
        .fill(&mut data)
        .map_err(|_| Error::internal("secure randomness unavailable"))?;
    Ok(hex::encode(data))
}

fn validate_state(state: &str) -> Result<()> {
    if state.len() != 67
        || !state.starts_with("p1.")
        || !state[3..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Error::access_denied("invalid step-up state"));
    }
    Ok(())
}


async fn integration(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    target: &RevisionTarget<'_>,
) -> Result<Integration> {
    super::get(
        backend,
        audit,
        target.cluster,
        target.tenant,
        target.integration_id,
    )
    .await?
    .ok_or_else(|| Error::access_denied("integration is outside tenant scope"))
}

pub async fn begin(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    providers: &ProviderRegistry,
    candidate: candidate::CandidateTarget<'_>,
    binding: SessionBinding<'_>,
) -> Result<Initiation> {
    let candidate::CandidateTarget { target, candidate_revision } = candidate;
    let SessionBinding { session_id, session_connector, subject_binding } = binding;
    if session_id.is_empty() || subject_binding.is_empty() {
        return Err(Error::bad_parameter("step-up session binding is required"));
    }
    let mut permission = operator
        .authorize(
            backend,
            Privilege::Publish,
            target.cluster,
            target.tenant,
            target.integration_id,
        )
        .await?;
    let current = integration(backend, audit, &target).await?;
    if !current.accepts_candidate()
        || current.revision != target.expected_revision
        || current.candidate_revision != Some(candidate_revision)
    {
        return Err(Error::already_exists(
            "enrollment or candidate revision changed",
        ));
    }
    let connector = current
        .publish_step_up_connector
        .as_deref()
        .ok_or_else(|| Error::access_denied("publishing does not require step-up"))?;
    if connector != session_connector {
        return Err(Error::access_denied(
            "step-up connector does not match session",
        ));
    }
    if connector == current.integration_id || connector == "local" {
        return Err(Error::access_denied("invalid step-up connector"));
    }
    let connector_revision = providers
        .snapshot()
        .revision(connector)
        .ok_or_else(|| Error::access_denied("step-up connector is not active"))?;
    let authority = providers
        .provider_authority(connector, connector_revision)
        .await?;
    permission.extend(authority.checks.clone());
    let policy_digest = authority.provider.step_up_policy_digest().await?;
    let state = format!("p1.{}", random_hex()?);
    let nonce = random_hex()?;
    let pkce = random_hex()?;
    let started = now()?;
    let expires = started
        .checked_add(TTL.as_secs())
        .ok_or_else(|| Error::internal("step-up expiry overflow"))?;
    let redirect = authority
        .provider
        .begin_step_up(BeginLogin {
            state: state.clone(),
            nonce: nonce.clone(),
            pkce_verifier: pkce.clone(),
            return_to: None,
        })
        .await
        .map_err(|e| Error::access_denied(e.message))?
        .redirect;
    let record = Stored {
        cluster: target.cluster.into(),
        tenant: target.tenant.into(),
        integration_id: target.integration_id.into(),
        candidate_revision,
        expected_revision: target.expected_revision,
        session_id: session_id.into(),
        actor: operator.actor().into(),
        connector: connector.into(),
        connector_revision,
        policy_digest,
        subject_binding: subject_binding.into(),
        nonce,
        pkce_verifier: pkce,
        started_at_unix: started,
        expires_at_unix: expires,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|_| Error::internal("serialize step-up transaction"))?;
    let state_digest = hex::encode(digest(&SHA256, state.as_bytes()).as_ref());
    permission
        .commit(|mut checks| async move {
            let storage_key = format!("{PREFIX}{state_digest}");
            checks.push(Condition::Absent {
                key: storage_key.clone(),
            });
            let event = pw_audit::AuditEvent::new("okta.publish_step_up.started")
                .with("actor", operator.actor())
                .with("cluster", target.cluster)
                .with("tenant", target.tenant)
                .with("integration", target.integration_id)
                .with("candidate_revision", candidate_revision.to_string());
            audit
                .commit(
                    pw_audit::AuditIntent::new(event, checks.clone(), None),
                    pw_backend::Batch {
                        operation_id: format!("step-up:{state_digest}"),
                        checks,
                        writes: vec![pw_backend::Mutation::Put(
                            Item::new(storage_key, bytes)
                                .with_expiry(UNIX_EPOCH + Duration::from_secs(expires)),
                        )],
                    },
                )
                .await?;
            Ok(())
        })
        .await?;
    Ok(Initiation {
        state,
        redirect: redirect.to_string(),
    })
}

pub struct SessionBinding<'a> {
    pub session_id: &'a str,
    pub session_connector: &'a str,
    pub subject_binding: &'a str,
}

pub struct Callback<'a> {
    pub state: &'a str,
    pub code: &'a str,
    pub operation_id: &'a str,
    pub connector: &'a str,
}

pub async fn finish(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    operator: &OktaAuthority,
    providers: &ProviderRegistry,
    candidate: candidate::CandidateTarget<'_>,
    binding: SessionBinding<'_>,
    callback: Callback<'_>,
) -> Result<Projection> {
    let candidate::CandidateTarget { target, candidate_revision } = candidate;
    let SessionBinding { session_id, session_connector, subject_binding } = binding;
    let Callback { state, code, operation_id, connector: callback_connector } = callback;
    let (record, witness) = consume(
        backend,
        &target,
        candidate_revision,
        SessionBinding { session_id, session_connector, subject_binding },
        state,
        operator.actor(),
        callback_connector,
    )
    .await?;
    let connector_revision = providers
        .snapshot()
        .revision(&record.connector)
        .ok_or_else(|| Error::access_denied("step-up connector is no longer active"))?;
    if connector_revision != record.connector_revision {
        return Err(Error::access_denied("step-up connector changed"));
    }
    let authority = providers
        .provider_authority(&record.connector, record.connector_revision)
        .await?;
    if authority.provider.step_up_policy_digest().await? != record.policy_digest {
        return Err(Error::access_denied("step-up policy changed"));
    }
    let fresh = authority
        .provider
        .complete_step_up(
            CallbackInput {
                state: state.into(),
                code: Some(code.into()),
                error: None,
                expected_nonce: Some(record.nonce),
                pkce_verifier: Some(record.pkce_verifier),
                redirect_uri: None,
                saml_request: None,
            },
            record.started_at_unix,
        )
        .await
        .map_err(|e| Error::access_denied(e.message))?;
    if fresh.username != operator.actor() || fresh.subject_binding != record.subject_binding {
        return Err(Error::access_denied(
            "step-up identity does not match operator",
        ));
    }
    let proof = candidate::VerifiedStepUp {
        expires_at_unix: record.expires_at_unix,
        checks: authority.checks,
        witness,
    };
    candidate::activate_with_step_up(
        backend,
        audit,
        operator,
        providers,
        candidate::CandidateTarget { target, candidate_revision },
        proof,
        operation_id,
    )
    .await
}

// Wrong browser, actor or action must not consume a legitimate pending request.
// An accepted callback, including an unsuccessful exchange, is never retryable.
async fn consume(
    backend: &Arc<dyn Backend>,
    target: &RevisionTarget<'_>,
    candidate_revision: u64,
    binding: SessionBinding<'_>,
    state: &str,
    actor: &str,
    callback_connector: &str,
) -> Result<(Stored, Condition)> {
    let SessionBinding { session_id, session_connector, subject_binding } = binding;
    validate_state(state)?;
    let storage_key = key(state);
    let item = backend.get(&storage_key).await?;
    let record: Stored = serde_json::from_slice(&item.value)
        .map_err(|_| Error::access_denied("invalid or spent step-up transaction"))?;
    if now()? >= record.expires_at_unix
        || record.cluster != target.cluster
        || record.tenant != target.tenant
        || record.integration_id != target.integration_id
        || record.expected_revision != target.expected_revision
        || record.candidate_revision != candidate_revision
        || record.session_id != session_id
        || record.connector != session_connector
        || record.connector != callback_connector
        || record.subject_binding != subject_binding
        || record.actor != actor
    {
        return Err(Error::access_denied(
            "step-up transaction is stale or bound to another session or action",
        ));
    }
    let expiry = UNIX_EPOCH
        .checked_add(Duration::from_secs(record.expires_at_unix))
        .ok_or_else(|| Error::access_denied("invalid step-up expiry"))?;
    let spent = backend
        .compare_and_swap(item, Item::new(storage_key, Vec::new()).with_expiry(expiry))
        .await
        .map_err(|_| Error::access_denied("step-up transaction already consumed"))?;
    Ok((
        record,
        Condition::Revision {
            key: spent.key,
            revision: spent.revision,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_is_strictly_versioned_and_lowercase() {
        let valid = "p1.".to_owned() + &"a".repeat(64);
        assert!(validate_state(&valid).is_ok());
        assert!(validate_state(&valid.to_uppercase()).is_err());
        assert!(validate_state(&valid[..66]).is_err());
        assert!(validate_state(&("p1.".to_owned() + &"g".repeat(64))).is_err());
    }

    #[tokio::test]
    async fn callback_preserves_original_binding_then_consumes_once() -> pw_test_support::TestResult
    {
        let backend: Arc<dyn Backend> = pw_backend::MemoryBackend::new();
        let state = format!("p1.{}", random_hex()?);
        let target = RevisionTarget {
            cluster: "cluster",
            tenant: "tenant",
            integration_id: "workforce",
            expected_revision: 4,
        };
        let start = now()?;
        let record = Stored {
            cluster: "cluster".into(),
            tenant: "tenant".into(),
            integration_id: "workforce".into(),
            candidate_revision: 3,
            expected_revision: 4,
            session_id: "session".into(),
            actor: "operator".into(),
            connector: "oidc".into(),
            connector_revision: 0,
            policy_digest: [0; 32],
            subject_binding: "subject".into(),
            nonce: random_hex()?,
            pkce_verifier: random_hex()?,
            started_at_unix: start,
            expires_at_unix: start + 300,
        };
        backend
            .create(Item::new(key(&state), serde_json::to_vec(&record)?))
            .await?;
        for (actor, session, rev, subject, connector) in [
            ("other", "session", 3, "subject", "oidc"),
            ("operator", "new", 3, "subject", "oidc"),
            ("operator", "session", 4, "subject", "oidc"),
            ("operator", "session", 3, "other", "oidc"),
            ("operator", "session", 3, "subject", "other"),
        ] {
            assert!(matches!(
                consume(
                    &backend, &target, rev,
                    SessionBinding { session_id: session, session_connector: "oidc", subject_binding: subject },
                    &state, actor, connector,
                ).await,
                Err(Error::AccessDenied(_))
            ));
        }
        let complete = || {
            consume(
                &backend, &target, 3,
                SessionBinding { session_id: "session", session_connector: "oidc", subject_binding: "subject" },
                &state, "operator", "oidc",
            )
        };
        let (left, right) = tokio::join!(complete(), complete());
        assert_ne!(left.is_ok(), right.is_ok(), "exactly one callback must win");
        let (_, witness) = left.or(right)?;
        backend.watermark(&[witness]).await?;
        assert_eq!(
            backend.get(&key(&state)).await?.expires,
            Some(UNIX_EPOCH + Duration::from_secs(record.expires_at_unix))
        );
        assert!(matches!(complete().await, Err(Error::AccessDenied(_))));
        Ok(())
    }
}

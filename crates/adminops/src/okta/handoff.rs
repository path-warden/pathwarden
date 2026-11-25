//! A short-lived intent to test a draft, not an IdP login or a browser credential.
//! The mTLS caller and the claiming web session must independently pass scoped admission.
use super::{accepted, key, OktaAuthority, Privilege, RevisionTarget};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use ring::{digest, rand::{SecureRandom, SystemRandom}};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::{Duration, SystemTime}};

#[derive(Serialize, Deserialize)]
pub struct Claim {
    pub tenant: String,
    pub integration_id: String,
    pub expected_revision: u64,
    pub candidate_revision: u64,
}

#[derive(Serialize, Deserialize)]
struct Ticket {
    cluster: String,
    actor: String,
    #[serde(default)]
    generic: bool,
    release: ReleaseRef,
    target: Claim,
}

fn address(token: &str) -> String {
    format!("/okta/test-handoffs/{}", hex::encode(digest::digest(&digest::SHA256, token.as_bytes())))
}

pub async fn issue(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, operator: &OktaAuthority,
    target: RevisionTarget<'_>, candidate_revision: u64,
) -> Result<String> {
    let RevisionTarget {cluster, tenant, integration_id, expected_revision} = target;
    let admission = operator.authorize(backend, Privilege::Test, cluster, tenant, integration_id).await?;
    let item = backend.get(&key(cluster, tenant, integration_id)).await?;
    let guard = Condition::Revision {key: item.key.clone(), revision: item.revision.clone()};
    let integration = accepted(backend, audit, item, cluster, tenant, integration_id).await?;
    if !integration.accepts_candidate()
        || integration.revision != expected_revision
        || integration.candidate_revision != Some(candidate_revision)
    {
        return Err(Error::already_exists("enrollment or candidate revision changed"));
    }
    issue_ticket(
        backend,
        audit,
        cluster,
        operator.actor(),
        Claim {
            tenant: tenant.into(),
            integration_id: integration_id.into(),
            expected_revision,
            candidate_revision,
        },
        Some(guard),
        admission,
    )
    .await
}

/// A generic handoff is an intent only. The session must prove current authority and
/// the exact persisted revision again when it starts the provider transaction.
pub async fn issue_generic(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    actor: &str,
    target: Claim,
    admission: pw_backend::authority::AdmissionChecks,
) -> Result<String> {
    issue_ticket(backend, audit, cluster, actor, target, None, admission).await
}

async fn issue_ticket(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    actor: &str,
    target: Claim,
    guard: Option<Condition>,
    admission: pw_backend::authority::AdmissionChecks,
) -> Result<String> {
    if !audit.is_bound_to(backend.as_ref()) {
        return Err(Error::access_denied("handoff authority mismatch"));
    }
    let generic = guard.is_none();
    let token = crate::random_token()?;
    let key = address(&token);
    let until = SystemTime::now() + Duration::from_secs(300);
    let kind = if generic { "sso.connector.test_handoff" } else { "okta.integration.test_handoff" };
    let event = AuditEvent::new(kind).with("actor", actor)
        .with("tenant", &target.tenant).with("integration", &target.integration_id).for_operation(&key, "handoff.issued");
    let data = serde_json::to_vec(&Ticket {cluster: cluster.into(), actor: actor.into(), generic,
        release: event.release_ref(), target }).map_err(|_| Error::internal("encode handoff"))?;
    admission.commit(|mut checks| async move {
        checks.extend(guard);
        checks.push(Condition::Absent {key:key.clone()});
        audit.commit(AuditIntent::new(event, checks.clone(), Some(until)), Batch {
            operation_id: format!("{key}:issue"), checks, writes: vec![Mutation::Put(Item::new(key, data).with_expiry(until))],
        }).await?;
        Ok(token)
    }).await
}

pub async fn claim(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, operator: &OktaAuthority, cluster: &str, ticket: &str,
) -> Result<Claim> {
    let (saved, item) = load(backend, audit, cluster, operator.actor(), ticket, false).await?;
    let admission = operator
        .authorize(
            backend,
            Privilege::Test,
            cluster,
            &saved.target.tenant,
            &saved.target.integration_id,
        )
        .await?;
    consume(backend, saved, item, admission).await
}

pub async fn claim_generic(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    actor: &str,
    ticket: &str,
    admission: pw_backend::authority::AdmissionChecks,
) -> Result<Claim> {
    let (saved, item) = load(backend, audit, cluster, actor, ticket, true).await?;
    consume(backend, saved, item, admission).await
}

async fn load(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    cluster: &str,
    actor: &str,
    ticket: &str,
    generic: bool,
) -> Result<(Ticket, Item)> {
    let denied = || Error::access_denied("invalid or expired test handoff");
    if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) || !audit.is_bound_to(backend.as_ref()) {
        return Err(denied());
    }
    let key = address(ticket);
    let item = backend.get(&key).await.map_err(|_| denied())?;
    let saved: Ticket = serde_json::from_slice(&item.value).map_err(|_| denied())?;
    if saved.generic != generic || saved.cluster != cluster || saved.actor != actor || saved.release.operation_id != key
        || saved.release.phase != "handoff.issued" || item.expires.is_none_or(|t| t <= SystemTime::now())
        || audit.check_release(&saved.release).await?.committed_revision != item.revision {
        return Err(denied());
    }
    Ok((saved, item))
}

async fn consume(
    backend: &Arc<dyn Backend>,
    saved: Ticket,
    item: Item,
    admission: pw_backend::authority::AdmissionChecks,
) -> Result<Claim> {
    let key = item.key;
    let denied = || Error::access_denied("invalid or expired test handoff");
    admission.commit(|mut checks| async move {
        checks.push(Condition::Revision {key:key.clone(), revision:item.revision.clone()});
        // Distinct batch IDs on simultaneous claim attempts: an idempotent replay must not win.
        let mut nonce = [0; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| Error::internal("handoff randomness unavailable"))?;
        backend.conditional_batch(Batch {operation_id:format!("{key}:claim:{}", hex::encode(nonce)), checks,
            writes:vec![Mutation::Delete {key, expected_revision:Some(item.revision)}]}).await.map_err(|_| denied())?;
        Ok(saved.target)
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_identity::Identity;
    use pw_rbac::{Action, BackendRoleStore, LabelSelector, Role, Rule, ResourceKind};
    use std::{collections::BTreeMap, sync::Arc};

    async fn authority(
        backend: Arc<dyn Backend>,
        audit: Arc<dyn Log>,
        actor: &str,
        integration: &str,
    ) -> Result<OktaAuthority> {
        let mut labels = BTreeMap::new();
        labels.insert("cluster".into(), "cluster-a".into());
        labels.insert("tenant".into(), "tenant-a".into());
        labels.insert("integration".into(), integration.into());
        let roles = BackendRoleStore::new(
            backend.clone(),
            audit.clone(),
            vec![Role {
                name: format!("okta-test-{actor}"),
                allow: vec![Rule {
                    resources: vec![ResourceKind::OktaIntegration],
                    actions: vec![Action::OktaPublish, Action::OktaTest],
                    labels: LabelSelector(labels),
                }],
                deny: vec![],
                session_ttl: None,
                delegated_step_up: Vec::new(),
                require_mfa: false,
            }],
        )
        .await?;
        Ok(OktaAuthority::new(
            backend,
            Identity {
                username: actor.into(),
                roles: vec![format!("okta-test-{actor}")],
                traits: BTreeMap::new(),
                mfa_verified: false,
            },
            roles,
        )?)
    }

    async fn seeded() -> Result<(Arc<dyn Backend>, Arc<dyn Log>, OktaAuthority)> {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let integration = super::super::tests::integration();
        let operator = authority(backend.clone(), audit.clone(), "operator", "int-1").await?;
        super::super::put(&backend, &audit, integration, 0, &operator, "seed").await?;
        let item = backend.get(&super::key("cluster-a", "tenant-a", "int-1")).await?;
        let mut stored: super::super::Stored = serde_json::from_slice(&item.value)
            .map_err(|_| Error::internal("invalid seeded integration"))?;
        stored.integration.candidate_revision = Some(7);
        let event = AuditEvent::new("okta.integration.changed")
            .with("actor", "operator")
            .for_operation("seed-candidate", "commit");
        stored.release = event.release_ref();
        let data = serde_json::to_vec(&stored).map_err(|_| Error::internal("encode seeded integration"))?;
        let check = Condition::Revision { key: item.key.clone(), revision: item.revision.clone() };
        audit.commit(
            AuditIntent::new(event, vec![check.clone()], None),
            Batch {
                operation_id: "seed-candidate".into(),
                checks: vec![check],
                writes: vec![Mutation::Put(Item::new(item.key, data))],
            },
        ).await?;
        Ok((backend, audit, operator))
    }

    #[tokio::test]
    async fn wrong_browser_identity_is_denied_without_consuming_ticket() -> Result<()> {
        let (backend, audit, operator) = seeded().await?;
        let ticket = issue(
            &backend,
            &audit,
            &operator,
            RevisionTarget {
                cluster: "cluster-a",
                tenant: "tenant-a",
                integration_id: "int-1",
                expected_revision: 1,
            },
            7,
        )
        .await?;
        let browser = authority(backend.clone(), audit.clone(), "different-operator", "int-1").await?;
        let error = claim(&backend, &audit, &browser, "cluster-a", &ticket)
            .await
            .err()
            .ok_or_else(|| Error::internal("a different browser identity claimed the ticket"))?;
        assert!(!error.to_string().contains(&ticket));
        assert!(backend.get(&address(&ticket)).await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn replay_is_denied_after_single_use_claim() -> Result<()> {
        let (backend, audit, operator) = seeded().await?;
        let ticket = issue(
            &backend,
            &audit,
            &operator,
            RevisionTarget {
                cluster: "cluster-a",
                tenant: "tenant-a",
                integration_id: "int-1",
                expected_revision: 1,
            },
            7,
        )
        .await?;
        let claimed = claim(&backend, &audit, &operator, "cluster-a", &ticket).await?;
        assert_eq!(claimed.candidate_revision, 7);
        let error = claim(&backend, &audit, &operator, "cluster-a", &ticket)
            .await
            .err()
            .ok_or_else(|| Error::internal("a handoff replay succeeded"))?;
        assert!(!error.to_string().contains(&ticket));
        Ok(())
    }

    #[tokio::test]
    async fn out_of_scope_browser_is_denied_without_leaking_ticket() -> Result<()> {
        let (backend, audit, operator) = seeded().await?;
        let ticket = issue(
            &backend,
            &audit,
            &operator,
            RevisionTarget {
                cluster: "cluster-a",
                tenant: "tenant-a",
                integration_id: "int-1",
                expected_revision: 1,
            },
            7,
        )
        .await?;
        let browser = authority(backend.clone(), audit.clone(), "operator", "other-integration").await?;
        let error = claim(&backend, &audit, &browser, "cluster-a", &ticket)
            .await
            .err()
            .ok_or_else(|| Error::internal("an out-of-scope browser claimed the ticket"))?;
        assert!(!error.to_string().contains(&ticket));
        assert!(backend.get(&address(&ticket)).await.is_ok());
        Ok(())
    }
}

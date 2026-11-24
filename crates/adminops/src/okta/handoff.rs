//! A short-lived intent to test a draft, not an IdP login or a browser credential.
//! The mTLS caller and the claiming web session must independently pass scoped admission.
use super::{accepted, key, IntegrationSource, OktaAuthority, Privilege, RevisionTarget};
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
    let mut bytes = [0; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| Error::internal("handoff randomness unavailable"))?;
    let token = hex::encode(bytes);
    let key = address(&token);
    let until = SystemTime::now() + Duration::from_secs(300);
    let event = AuditEvent::new("okta.integration.test_handoff").with("actor", operator.actor())
        .with("tenant", tenant).with("integration", integration_id).for_operation(&key, "handoff.issued");
    let data = serde_json::to_vec(&Ticket {cluster: cluster.into(), actor: operator.actor().into(),
        release: event.release_ref(), target: Claim { tenant: tenant.into(), integration_id: integration_id.into(),
        expected_revision, candidate_revision } }).map_err(|_| Error::internal("encode handoff"))?;
    admission.commit(|mut checks| async move {
        checks.extend([guard, Condition::Absent {key:key.clone()}]);
        audit.commit(AuditIntent::new(event, checks.clone(), Some(until)), Batch {
            operation_id: format!("{key}:issue"), checks, writes: vec![Mutation::Put(Item::new(key, data).with_expiry(until))],
        }).await?;
        Ok(token)
    }).await
}

pub async fn claim(
    backend: &Arc<dyn Backend>, audit: &Arc<dyn Log>, operator: &OktaAuthority, cluster: &str, ticket: &str,
) -> Result<Claim> {
    let denied = || Error::access_denied("invalid or expired test handoff");
    if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) || !audit.is_bound_to(backend.as_ref()) {
        return Err(denied());
    }
    let key = address(ticket);
    let item = backend.get(&key).await.map_err(|_| denied())?;
    let saved: Ticket = serde_json::from_slice(&item.value).map_err(|_| denied())?;
    if saved.cluster != cluster || saved.actor != operator.actor() || saved.release.operation_id != key
        || saved.release.phase != "handoff.issued" || item.expires.is_none_or(|t| t <= SystemTime::now())
        || audit.check_release(&saved.release).await?.committed_revision != item.revision {
        return Err(denied());
    }
    let admission = operator.authorize(backend, Privilege::Test, cluster, &saved.target.tenant, &saved.target.integration_id).await?;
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

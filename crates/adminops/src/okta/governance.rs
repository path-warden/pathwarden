//! Receipt-backed governance decisions. Only explicit assignment reconciliation can write upstream.
use super::{
    accepted_snapshot, part, Integration, IntegrationMode, IntegrationSource, OktaAuthority,
    Privilege, RevisionTarget,
};
use pw_audit::{AuditEvent, AuditIntent, Log, ReleaseRef};
use pw_backend::{authority::AdmissionChecks, Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::sync::{Arc, OnceLock};

pub mod catalog;
pub mod dispatch;
pub mod hierarchy;
mod effective;
mod impact;
pub mod membership;
pub mod policy;
pub mod review;
pub mod writes;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub expected_revision: u64,
    pub command: serde_json::Value,
}

fn decode<T: DeserializeOwned>(value: serde_json::Value) -> Result<T> {
    serde_json::from_value(value).map_err(|_| Error::bad_parameter("invalid governance command"))
}

pub async fn command(
    ctx: &Governance<'_>,
    action: &str,
    input: serde_json::Value,
) -> Result<serde_json::Value> {
    match action {
        "policy" => policy::command(ctx, decode(input)?).await,
        "review" => review::review(ctx, decode(input)?).await,
        "portal" => review::portal(ctx, decode(input)?).await,
        _ => Err(Error::bad_parameter("unknown governance action")),
    }
}

pub struct Governance<'a> {
    pub backend: &'a Arc<dyn Backend>,
    pub audit: &'a Arc<dyn Log>,
    pub authority: &'a OktaAuthority,
    pub target: RevisionTarget<'a>,
    generation: OnceLock<u64>,
}
#[derive(Deserialize, Serialize)]
struct Accepted<T> {
    key: String,
    data: T,
    release: ReleaseRef,
}

impl<'a> Governance<'a> {
    pub fn new(backend: &'a Arc<dyn Backend>, audit: &'a Arc<dyn Log>, authority: &'a OktaAuthority, target: RevisionTarget<'a>) -> Self {
        Self { backend, audit, authority, target, generation: OnceLock::new() }
    }

    /// Generation zero keeps the original keyspace. Re-enrollment never rewrites
    /// old decisions or confuses their receipts with authority in the new generation.
    pub(super) fn physical(&self, key: String) -> Result<String> {
        match self.generation.get() {
            Some(0) => Ok(key),
            Some(g) => Ok(format!("/okta/generations/{g}{key}")),
            None => Err(Error::access_denied("enrollment admission required")),
        }
    }
    pub(super) fn actor(&self) -> &str {
        self.authority.actor()
    }
    pub(super) fn key(&self, domain: &str, id: &str) -> String {
        format!(
            "/okta/governance/{}/{}/{}/{}/{}",
            part(self.target.cluster),
            part(self.target.tenant),
            part(self.target.integration_id),
            domain,
            part(id)
        )
    }
    async fn binding(&self) -> Result<(Integration, Condition)> {
        let t = &self.target;
        let (e, c) = accepted_snapshot(
            self.backend,
            self.audit,
            t.cluster,
            t.tenant,
            t.integration_id,
        )
        .await?
        .ok_or_else(|| Error::access_denied("governance enrollment required"))?;
        if e.revision != t.expected_revision || *self.generation.get_or_init(|| e.generation) != e.generation {
            return Err(Error::already_exists("integration revision changed"));
        }
        Ok((e, c))
    }
    pub(super) async fn lifecycle_admit(&self, privilege: Privilege) -> Result<(Integration, AdmissionChecks)> {
        let t = &self.target;
        let mut checks = self.authority.authorize(self.backend, privilege, t.cluster, t.tenant, t.integration_id).await?;
        let (e, c) = self.binding().await?;
        if e.source != IntegrationSource::Managed {
            return Err(Error::access_denied("static integrations are configuration owned"));
        }
        checks.add_conditions(vec![c]);
        checks.check()?;
        self.backend.watermark(checks.conditions()).await?;
        Ok((e, checks))
    }
    async fn enrollment(&self) -> Result<(Integration, Condition)> {
        let (e, c) = self.binding().await?;
        if e.lifecycle != super::Lifecycle::Active || !e.enabled
            || e.active_revision.is_none()
            || e.source != IntegrationSource::Managed
            || e.mode == IntegrationMode::LoginOnly
            || !e.prerequisites.reader
            || !e.prerequisites.worker
        {
            return Err(Error::access_denied("active workforce reader required"));
        }
        Ok((e, c))
    }
    pub(super) async fn admit(
        &self,
        privilege: Privilege,
    ) -> Result<(Integration, AdmissionChecks)> {
        let t = &self.target;
        let mut checks = self
            .authority
            .authorize(
                self.backend,
                privilege,
                t.cluster,
                t.tenant,
                t.integration_id,
            )
            .await?;
        self.bind(&mut checks).await.map(|e| (e, checks))
    }
    async fn bind(&self, checks: &mut AdmissionChecks) -> Result<Integration> {
        let (e, c) = self.enrollment().await?;
        checks.add_conditions(vec![c]);
        checks.check()?;
        self.backend.watermark(checks.conditions()).await?;
        Ok(e)
    }
    pub(super) async fn session(&self) -> Result<(Integration, AdmissionChecks)> {
        if !self.authority.roles.bound_to(self.backend) {
            return Err(Error::access_denied("authority backend mismatch"));
        }
        let mut checks = self
            .authority
            .caller_checks
            .clone()
            .ok_or_else(|| Error::access_denied("verified session or certificate required"))?;
        self.bind(&mut checks).await.map(|e| (e, checks))
    }
    pub(super) async fn load<T: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<(Option<T>, Condition)> {
        let key = self.physical(key.to_owned())?;
        match self.backend.get(&key).await {
            Err(Error::NotFound(_)) => Ok((None, Condition::Absent { key })),
            Err(e) => Err(e),
            Ok(item) => {
                let data = self.accepted_item(&item).await?;
                Ok((
                    Some(data),
                    Condition::Revision {
                        key: item.key,
                        revision: item.revision,
                    },
                ))
            }
        }
    }

    pub(super) async fn accepted_item<T: DeserializeOwned>(&self, item: &Item) -> Result<T> {
        let envelope: Accepted<T> = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid governance document"))?;
        if envelope.key != item.key || self.audit.check_release(&envelope.release).await?.committed_revision != item.revision {
            return Err(Error::access_denied("unaccepted governance document"));
        }
        Ok(envelope.data)
    }
    fn document<T: Serialize>(key: String, value: &T, event: &AuditEvent) -> Result<Mutation> {
        let bytes = serde_json::to_vec(&Accepted { key: key.clone(), data: value, release: event.release_ref() })
            .map_err(|_| Error::internal("encode governance document"))?;
        Ok(Mutation::Put(Item::new(key, bytes)))
    }

    pub(super) async fn save<T: Serialize>(
        &self,
        key: String,
        value: &T,
        checks: AdmissionChecks,
        conditions: Vec<Condition>,
        event: &'static str,
    ) -> Result<()> {
        self.publish(key, value, checks, conditions, event, None)
            .await
            .map(|_| ())
    }

    /// The companion, if any, is accepted under the same receipt and fences.
    pub(super) async fn publish<T: Serialize>(
        &self,
        key: String,
        value: &T,
        mut checks: AdmissionChecks,
        conditions: Vec<Condition>,
        event: &'static str,
        companion: Option<Companion<'_>>,
    ) -> Result<String> {
        let key = self.physical(key)?;
        let id = crate::random_token()?;
        let ev = AuditEvent::new(event)
            .with("actor", self.actor())
            .with("cluster", self.target.cluster)
            .with("tenant", self.target.tenant)
            .with("integration", self.target.integration_id)
            .with(
                "resource_digest",
                hex::encode(ring::digest::digest(&ring::digest::SHA256, key.as_bytes()).as_ref()),
            )
            .for_operation(&id, "commit");
        let mut writes = vec![Self::document(key, value, &ev)?];
        match companion {
            None => (),
            Some(Companion::Projection(policy)) => writes.push(Self::document(
                self.physical(self.key("policy", "current"))?, policy, &ev)?),
            Some(Companion::Promotion(integration)) => {
                integration.validate()?;
            let key = super::key(
                &integration.cluster,
                &integration.tenant,
                &integration.integration_id,
            );
            let bytes = serde_json::to_vec(&super::Stored {
                integration,
                release: ev.release_ref(),
            })
            .map_err(|_| Error::internal("encode managed integration"))?;
            writes.push(Mutation::Put(Item::new(key, bytes)));
            }
        }
        checks.add_conditions(conditions);
        checks
            .commit(|checks| async move {
                let receipt = self
                    .audit
                    .commit(
                        AuditIntent::new(ev, checks.clone(), None),
                        Batch {
                            operation_id: format!("{id}:state"),
                            checks,
                            writes,
                        },
                    )
                    .await?;
                Ok(receipt.committed_revision)
            })
            .await
    }
    pub(super) async fn verify(
        &self,
        mut checks: AdmissionChecks,
        conditions: Vec<Condition>,
    ) -> Result<()> {
        checks.add_conditions(conditions);
        checks
            .commit(|checks| async move {
                self.backend.watermark(&checks).await?;
                Ok(())
            })
            .await
    }
}

pub(super) enum Companion<'a> {
    Projection(&'a policy::Policy),
    Promotion(&'a Integration),
}

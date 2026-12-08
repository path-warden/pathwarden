//! Direct AWS account assignments are separately enrolled; no inbound connector,
//! local role, or AWS discovery result expands the set of writable tuples.
mod client;
mod lifecycle;
#[cfg(test)]
mod tests;

use crate::AuthState;
pub use client::Edge;
use client::{Client, CredentialRefs};
pub use lifecycle::{run_scheduled, Command, Phase, Status};
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    cluster: String,
    tenant: String,
    integration: String,
    region: String,
    identity_store_id: String,
    reader: CredentialRefs,
    writer: Option<CredentialRefs>,
    max_grant_secs: u64,
    edges: BTreeMap<String, Allowed>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Allowed {
    edge: Edge,
    requester: String,
    reviewer: String,
    consenter: String,
}
struct Registration {
    config: Config,
    digest: String,
    client: Client,
}
#[derive(Clone, Default)]
pub struct Registrations(Arc<BTreeMap<(String, String), Registration>>);

fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && !matches!(s, "." | "..")
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::internal("AWS assignment encoding failed"))
}
fn digest<T: Serialize>(v: &T) -> Result<String> {
    Ok(hex::encode(Sha256::digest(encode(v)?)))
}
fn now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::unavailable("invalid clock"))
}
fn validate_tuple(e: &Edge) -> bool {
    let Some(instance) = e.instance_arn.strip_prefix("arn:aws:sso:::instance/") else {
        return false;
    };
    let Some(suffix) = instance
        .strip_prefix("ssoins-")
        .or_else(|| instance.strip_prefix("ins-"))
    else {
        return false;
    };
    let Some((ps_instance, ps)) = e
        .permission_set_arn
        .strip_prefix("arn:aws:sso:::permissionSet/")
        .and_then(|s| s.split_once('/'))
    else {
        return false;
    };
    let principal = e
        .principal_id
        .split_once('-')
        .filter(|(prefix, rest)| {
            prefix.len() == 10 && prefix.bytes().all(|c| c.is_ascii_hexdigit()) && rest.len() == 36
        })
        .map_or(e.principal_id.as_str(), |(_, id)| id);
    suffix.len() == 16
        && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
        && ps_instance == instance
        && ps
            .strip_prefix("ps-")
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|c| c.is_ascii_alphanumeric()))
        && e.account_id.len() == 12
        && e.account_id.bytes().all(|c| c.is_ascii_digit())
        && matches!(e.principal_type.as_str(), "USER" | "GROUP")
        && principal.len() == 36
        && uuid::Uuid::parse_str(principal).is_ok()
}

impl Registrations {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn parse(bytes: &[u8], cluster: &str) -> Result<Self> {
        let configs: Vec<Config> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid AWS assignments file"))?;
        if configs.len() > 64 {
            return Err(Error::bad_parameter("too many AWS registrations"));
        }
        let mut regs = BTreeMap::new();
        let mut tuples = BTreeSet::new();
        for cfg in configs {
            if cfg.cluster != cluster
                || !segment(cluster)
                || !segment(&cfg.tenant)
                || !segment(&cfg.integration)
                || !segment(&cfg.identity_store_id)
                || !(1..=86400).contains(&cfg.max_grant_secs)
                || !(1..=64).contains(&cfg.edges.len())
            {
                return Err(Error::bad_parameter("invalid AWS registration scope"));
            }
            for (name, a) in &cfg.edges {
                if !segment(name)
                    || !validate_tuple(&a.edge)
                    || [&a.requester, &a.reviewer, &a.consenter]
                        .iter()
                        .any(|s| s.is_empty() || s.len() > 256 || s.chars().any(char::is_control))
                    || a.requester == a.reviewer
                    || a.reviewer == a.consenter
                    || !tuples.insert(a.edge.clone())
                {
                    return Err(Error::bad_parameter(
                        "invalid, overlapping or ambiguously reviewed AWS edge",
                    ));
                }
            }
            let reg = Registration {
                digest: digest(&cfg)?,
                client: Client::new(&cfg.region, &cfg.reader, cfg.writer.as_ref())?,
                config: cfg,
            };
            if regs
                .insert(
                    (reg.config.tenant.clone(), reg.config.integration.clone()),
                    reg,
                )
                .is_some()
            {
                return Err(Error::bad_parameter("duplicate AWS registration"));
            }
        }
        Ok(Self(Arc::new(regs)))
    }
    fn find(&self, tenant: &str, integration: &str) -> Result<&Registration> {
        self.0
            .get(&(tenant.into(), integration.into()))
            .ok_or_else(|| Error::not_found("AWS registration not found"))
    }
    pub async fn enroll(&self, s: &AuthState) -> Result<()> {
        for reg in self.0.values() {
            reg.enroll(s).await?;
        }
        // Removing credentials is not a drain. Refuse to serve after a restart
        // that would leave active authority or unsettled remote writes orphaned.
        let prefix = format!("/aws-assignments/v1/registrations/{}/", s.cluster);
        for item in s
            .backend
            .get_range(&prefix, &format!("{prefix}\u{10ffff}"), 0)
            .await?
        {
            let row: Status = serde_json::from_slice(&item.value)
                .map_err(|_| Error::unavailable("invalid AWS registration journal"))?;
            if (row.enabled || row.edges.values().any(|e| e.phase.unsettled()))
                && self.find(&row.tenant, &row.integration).is_err()
            {
                return Err(Error::bad_parameter(
                    "restore AWS registration and drain owned edges before removing credentials",
                ));
            }
        }
        Ok(())
    }
    pub async fn status(&self, s: &AuthState, tenant: &str, integration: &str) -> Result<Status> {
        let (row, _) = self.find(tenant, integration)?.load(s).await?;
        Ok(row)
    }
}
impl Registration {
    fn key(&self) -> String {
        format!(
            "/aws-assignments/v1/registrations/{}/{}/{}",
            self.config.cluster, self.config.tenant, self.config.integration
        )
    }
    async fn load(&self, s: &AuthState) -> Result<(Status, Condition)> {
        let item = s.backend.get(&self.key()).await?;
        let row: Status = serde_json::from_slice(&item.value)
            .map_err(|_| Error::unavailable("invalid AWS registration journal"))?;
        if row.config_digest != self.digest {
            return Err(Error::access_denied(
                "AWS registration differs from durable authority",
            ));
        }
        if s.audit
            .check_release(&row.receipt)
            .await?
            .committed_revision
            != item.revision
        {
            return Err(Error::access_denied("unreleased AWS registration revision"));
        }
        Ok((
            row,
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        ))
    }
    async fn enroll(&self, s: &AuthState) -> Result<()> {
        match self.load(s).await {
            Ok(_) => return Ok(()),
            Err(Error::NotFound(_)) => (),
            Err(e) => return Err(e),
        }
        let mut checks = vec![Condition::Absent { key: self.key() }];
        let mut writes = Vec::with_capacity(self.config.edges.len() + 1);
        for a in self.config.edges.values() {
            let k = format!("/aws-assignments/v1/owners/{}", digest(&a.edge)?);
            checks.push(Condition::Absent { key: k.clone() });
            writes.push(Mutation::Put(Item::new(k, self.key().into_bytes())));
        }
        let event = self.event("aws.assignment.enrolled", "owner-file");
        let row = Status::new(self, event.release_ref());
        writes.push(Mutation::Put(Item::new(self.key(), encode(&row)?)));
        publish(s, event, checks, writes).await
    }
    fn event(&self, kind: &str, actor: &str) -> AuditEvent {
        let mut e = AuditEvent::new(kind)
            .with("cluster", &self.config.cluster)
            .with("tenant", &self.config.tenant)
            .with("integration", &self.config.integration)
            .with("actor", actor);
        e.phase = "commit".into();
        e
    }
}
async fn publish(
    s: &AuthState,
    event: AuditEvent,
    checks: Vec<Condition>,
    writes: Vec<Mutation>,
) -> Result<()> {
    let batch = Batch {
        operation_id: event.operation_id.clone(),
        checks: checks.clone(),
        writes,
    };
    s.audit
        .commit(AuditIntent::new(event, checks, None), batch)
        .await?;
    Ok(())
}

use crate::source::SourceProvenance;
use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_identity::{AuthContext, Identity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const GRANT_PREFIX: &str = "/pathway_delegation_grants/";
const DENIED_ROLES: &[&str] = &["admin", "bot", "pathways-orchestrator", "proxy"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct GrantRequest {
    pub owner: Identity,
    pub source_hash: String,
    pub parent: SourceProvenance,
    pub source_expires_at: SystemTime,
    pub parent_expires_at: SystemTime,
    pub pinned_ip: Option<IpAddr>,
    pub cluster: String,
    pub roles: Vec<String>,
    pub pathway_id: String,
    pub operation_id: String,
    pub ttl: Duration,
    pub checks: Vec<Condition>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrantRecord {
    request: GrantRequest,
    expires_at: SystemTime,
    event: AuditEvent,
}

/// An accepted immutable grant. Construction and its authority predicates stay inside the store.
#[derive(Debug, Clone)]
pub(crate) struct StoredDelegationGrant {
    pub(crate) request: GrantRequest,
    pub(crate) expires_at: SystemTime,
    key: String,
    revision: String,
}

impl StoredDelegationGrant {
    pub fn authority_condition(&self) -> Condition {
        Condition::Revision {
            key: self.key.clone(),
            revision: self.revision.clone(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct DelegationGrantStore {
    backend: Arc<dyn Backend>,
    audit: Arc<dyn Log>,
}

pub(crate) struct DelegationGrantRequest<'a> {
    pub(crate) parent: &'a AuthContext,
    pub(crate) cluster: &'a str,
    pub(crate) origin: SourceProvenance,
    pub(crate) roles: Vec<String>,
    pub(crate) pathway_id: &'a str,
    pub(crate) ttl: Duration,
    pub(crate) operation_id: &'a str,
    pub(crate) checks: Vec<Condition>,
}


fn grant_key(pathway_id: &str) -> Result<String> {
    if pathway_id.is_empty()
        || pathway_id.len() > 128
        || !pathway_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::bad_parameter("invalid delegation pathway identity"));
    }
    Ok(format!("{GRANT_PREFIX}{pathway_id}"))
}

fn scope_hash(request: &GrantRequest) -> Result<String> {
    let bytes = serde_json::to_vec(&("pathway-delegation-v1", request))
        .map_err(|_| Error::internal("delegation scope encode"))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

impl DelegationGrantStore {
    pub fn new(backend: Arc<dyn Backend>, audit: Arc<dyn Log>) -> Self {
        Self { backend, audit }
    }

    pub async fn create(
        &self,
        request: DelegationGrantRequest<'_>,
    ) -> Result<StoredDelegationGrant> {
        let DelegationGrantRequest {
            parent,
            cluster,
            origin,
            roles,
            pathway_id,
            ttl,
            operation_id,
            checks,
        } = request;
        if !self.audit.is_bound_to(self.backend.as_ref()) {
            return Err(Error::bad_parameter(
                "delegation audit and authority must share a backend",
            ));
        }
        let certificate = parent.certificate();
        if certificate.is_some_and(|source| {
            source.route_to_app.is_some()
                || source.route_to_database.is_some()
                || source.route_to_cluster.is_some()
                || source.cluster != cluster
        }) || roles.iter().any(|role| {
            !parent.identity().roles.contains(role) || DENIED_ROLES.contains(&role.as_str())
        }) {
            return Err(Error::access_denied("delegation exceeds its source scope"));
        }
        let now = SystemTime::now();
        if operation_id.is_empty()
            || parent.source_binding().is_empty()
            || ttl.is_zero()
            || parent.expires_at() <= now
            || parent.source_expires_at() <= now
            || origin.expires_at <= now
        {
            return Err(Error::access_denied(
                "delegation source authority is not live",
            ));
        }
        let key = grant_key(pathway_id)?;
        let request = GrantRequest {
            owner: parent.identity().clone(),
            source_hash: format!("{:x}", Sha256::digest(parent.source_binding().as_bytes())),
            parent: origin,
            source_expires_at: parent.source_expires_at(),
            parent_expires_at: parent.expires_at(),
            pinned_ip: certificate.and_then(|source| source.pinned_ip),
            cluster: cluster.into(),
            roles,
            pathway_id: pathway_id.into(),
            operation_id: operation_id.into(),
            ttl,
            checks,
        };
        let hash = scope_hash(&request)?;
        let record: GrantRecord = match self.backend.get(&key).await {
            Ok(item) => serde_json::from_slice(&item.value)
                .map_err(|_| Error::access_denied("invalid delegation grant"))?,
            Err(Error::NotFound(_)) => {
                let expires_at = now
                    .checked_add(ttl)
                    .ok_or_else(|| Error::bad_parameter("delegation TTL overflow"))?
                    .min(parent.expires_at())
                    .min(parent.source_expires_at())
                    .min(request.parent.expires_at);
                let event = AuditEvent::new("pathway.delegation_grant_created")
                    .for_operation(operation_id, "grant")
                    .with("pathway", pathway_id)
                    .with("owner", &request.owner.username)
                    .with("source_hash", &request.source_hash)
                    .with("parent_operation_id", &request.parent.operation_id)
                    .with("parent_credential_id", &request.parent.credential_id)
                    .with("scope_hash", &hash);
                GrantRecord {
                    request: request.clone(),
                    expires_at,
                    event,
                }
            }
            Err(error) => return Err(error),
        };
        if record.request != request {
            return Err(Error::already_exists("delegation grant request changed"));
        }
        if record.expires_at <= now {
            return Err(Error::access_denied("delegation grant expired"));
        }
        let value =
            serde_json::to_vec(&record).map_err(|_| Error::internal("delegation grant encode"))?;
        self.audit
            .commit(
                AuditIntent::new(record.event, request.checks, Some(record.expires_at)),
                Batch {
                    operation_id: format!("{operation_id}:grant"),
                    checks: vec![Condition::Absent { key: key.clone() }],
                    writes: vec![Mutation::Put(Item::new(&key, value))],
                },
            )
            .await?;
        self.get(pathway_id).await
    }

    pub async fn get(&self, pathway_id: &str) -> Result<StoredDelegationGrant> {
        let key = grant_key(pathway_id)?;
        let item = self.backend.get(&key).await?;
        let record: GrantRecord = serde_json::from_slice(&item.value)
            .map_err(|_| Error::access_denied("invalid delegation grant"))?;
        let release = record.event.release_ref();
        let now = SystemTime::now();
        if item.key != key
            || record.request.pathway_id != pathway_id
            || release.operation_id != record.request.operation_id
            || release.phase != "grant"
            || record.expires_at <= now
            || record.request.source_expires_at <= now
            || record.request.parent_expires_at <= now
            || record.expires_at > record.request.source_expires_at
            || record.expires_at > record.request.parent_expires_at
            || record.expires_at > record.request.parent.expires_at
        {
            return Err(Error::access_denied(
                "delegation grant binding expired or changed",
            ));
        }
        let receipt = self.audit.check_release(&release).await?;
        if receipt.committed_revision != item.revision
            || receipt.scope_hash.as_deref() != Some(scope_hash(&record.request)?.as_str())
        {
            return Err(Error::access_denied(
                "delegation grant is not accepted at its current revision",
            ));
        }
        Ok(StoredDelegationGrant {
            request: record.request,
            expires_at: record.expires_at,
            key,
            revision: item.revision,
        })
    }
}

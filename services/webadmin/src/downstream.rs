//! Outbound SAML is independently enrolled. Private keys and SP metadata never
//! enter the authority journal; each replica must possess the exact manifest
//! whose revision and digest are currently accepted by the audit backend.
mod protocol;
mod serving;
use crate::WebState;
use protocol::Protocol;
use pw_audit::{AuditEvent, AuditIntent, ReleaseRef};
use pw_backend::{Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
pub(crate) use serving::router;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceProvider {
    entity_id: String,
    idp_entity_id: String,
    start_url: String,
    idp_redirect_url: String,
    acs: String,
    metadata_xml: String,
    metadata_pin: String,
    outbound_key_env: String,
    outbound_certificate: String,
    overlap_certificate: Option<String>,
    subject_secret_env: String,
    connector: String,
    allowed_roles: Vec<String>,
    allowed_traits: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    cluster: String,
    tenant: String,
    id: String,
    revision: u64,
    enabled: bool,
    provider: Option<ServiceProvider>,
}
struct Entry {
    manifest: Manifest,
    fingerprint: String,
    protocol: Option<Protocol>,
}
#[derive(Clone, Default)]
pub struct Installations(Arc<BTreeMap<(String, String), Entry>>);
#[derive(Serialize, Deserialize)]
struct Accepted {
    revision: u64,
    enabled: bool,
    fingerprint: String,
    active_key: Option<String>,
    overlap_key: Option<String>,
    retire_after: Option<std::time::SystemTime>,
    release: ReleaseRef,
}
fn digest(data: &[u8]) -> String {
    hex::encode(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}
fn segment(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && !matches!(v, "." | "..")
}
fn https(raw: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| Error::bad_parameter("invalid downstream endpoint"))?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.as_str() != raw
    {
        return Err(Error::bad_parameter(
            "downstream endpoint must be a canonical HTTPS URL",
        ));
    }
    Ok(url)
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| Error::internal("encode downstream SAML authority"))
}
fn denied() -> Error {
    Error::access_denied("downstream application or authority unavailable")
}
impl Installations {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn parse(bytes: &[u8], cluster: &str) -> Result<Self> {
        Self::parse_with(bytes, cluster, |name| std::env::var(name).ok())
    }
    pub(crate) fn parse_with(
        bytes: &[u8],
        cluster: &str,
        resolve: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let inputs: Vec<Manifest> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid downstream SAML owner file"))?;
        if inputs.len() > 128 {
            return Err(Error::bad_parameter(
                "too many downstream SAML registrations",
            ));
        }
        let mut records = BTreeMap::new();
        let mut entities = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for m in inputs {
            if m.cluster != cluster
                || !segment(cluster)
                || !segment(&m.tenant)
                || !segment(&m.id)
                || m.revision == 0
                || m.enabled != m.provider.is_some()
            {
                return Err(Error::bad_parameter(
                    "invalid downstream registration or disabled tombstone",
                ));
            }
            let mut binding = encode(&m)?;
            let protocol = if let Some(p) = &m.provider {
                let sso = https(&p.idp_redirect_url)?;
                https(&p.start_url)?;
                https(&p.acs)?;
                if sso.path() != format!("/web/saml/{}/{}/sso", m.tenant, m.id)
                    || sso.query().is_some()
                    || !segment(&p.connector)
                    || p.allowed_roles.is_empty()
                    || p.allowed_roles.len() > 64
                    || p.allowed_roles.iter().any(|r| !segment(r))
                    || p.allowed_traits.len() > 32
                    || p.allowed_traits.iter().any(|a| !segment(a))
                    || !entities.insert(p.entity_id.clone())
                    || !entities.insert(p.idp_entity_id.clone())
                    || !endpoints.insert(p.acs.clone())
                {
                    return Err(Error::bad_parameter(
                        "ambiguous downstream registration or invalid release policy",
                    ));
                }
                // Only named downstream secrets are read. Inbound login credentials,
                // SP private keys and ambient signing-key discovery are not inputs.
                let secret = |name: &str| -> Result<String> {
                    if !name.starts_with("PATHWARD_IDP_")
                        || !name
                            .bytes()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                    {
                        return Err(Error::bad_parameter(
                            "dedicated PATHWARD_IDP_ secret reference required",
                        ));
                    }
                    resolve(name)
                        .ok_or_else(|| Error::bad_parameter("downstream secret unavailable"))
                };
                let signer = secret(&p.outbound_key_env)?;
                let pairwise = secret(&p.subject_secret_env)?;
                if signer == pairwise || !keys.insert(digest(pairwise.as_bytes())) {
                    return Err(Error::bad_parameter(
                        "use independent downstream keys per application",
                    ));
                }
                binding.extend_from_slice(digest(pairwise.as_bytes()).as_bytes());
                let namespace =
                    encode(&(&m.cluster, &m.tenant, &m.id, &p.entity_id, &p.connector))?;
                let protocol =
                    Protocol::build(p, &digest(&namespace), &signer, pairwise.as_bytes())?;
                if !keys.insert(protocol.active_key.clone())
                    || protocol
                        .overlap_key
                        .as_ref()
                        .is_some_and(|id| !keys.insert(id.clone()))
                {
                    return Err(Error::bad_parameter(
                        "outbound signer reused across registrations",
                    ));
                }
                Some(protocol)
            } else {
                None
            };
            let key = (m.tenant.clone(), m.id.clone());
            if records
                .insert(
                    key,
                    Entry {
                        manifest: m,
                        fingerprint: digest(&binding),
                        protocol,
                    },
                )
                .is_some()
            {
                return Err(Error::bad_parameter("duplicate downstream registration"));
            }
        }
        Ok(Self(Arc::new(records)))
    }
    pub async fn install(&self, web: &WebState) -> Result<()> {
        let prefix = format!("/downstream-saml/v1/registrations/{}/", web.cluster);
        for row in web
            .backend
            .get_range(&prefix, &format!("{prefix}\u{10ffff}"), 0)
            .await?
        {
            let current: Accepted = serde_json::from_slice(&row.value).map_err(|_| denied())?;
            let scope = row
                .key
                .strip_prefix(&prefix)
                .and_then(|s| s.split_once('/'))
                .ok_or_else(denied)?;
            if current.enabled && !self.0.contains_key(&(scope.0.into(), scope.1.into())) {
                return Err(Error::bad_parameter(
                    "publish a disabled SP revision before removing its manifest",
                ));
            }
        }
        for entry in self.0.values() {
            entry.install(web).await?;
        }
        Ok(())
    }
    fn get(&self, tenant: &str, id: &str) -> Result<&Entry> {
        self.0
            .get(&(tenant.into(), id.into()))
            .filter(|e| e.manifest.enabled)
            .ok_or_else(|| Error::not_found("downstream application not found"))
    }
}
impl Entry {
    fn key(&self) -> String {
        format!(
            "/downstream-saml/v1/registrations/{}/{}/{}",
            self.manifest.cluster, self.manifest.tenant, self.manifest.id
        )
    }
    fn event(&self, kind: &str, actor: &str) -> AuditEvent {
        let m = &self.manifest;
        let mut e = AuditEvent::new(kind)
            .with("cluster", &m.cluster)
            .with("tenant", &m.tenant)
            .with("sp", &m.id)
            .with("revision", m.revision.to_string())
            .with("actor", actor);
        e.phase = "commit".into();
        e
    }
    async fn current(&self, web: &WebState) -> Result<(Accepted, Condition)> {
        let item = web.backend.get(&self.key()).await?;
        let accepted: Accepted = serde_json::from_slice(&item.value).map_err(|_| denied())?;
        if web
            .audit
            .check_release(&accepted.release)
            .await?
            .committed_revision
            != item.revision
        {
            return Err(denied());
        }
        Ok((
            accepted,
            Condition::Revision {
                key: item.key,
                revision: item.revision,
            },
        ))
    }
    async fn install(&self, web: &WebState) -> Result<()> {
        let m = &self.manifest;
        let key = self.key();
        let active_key = self.protocol.as_ref().map(|p| p.active_key.clone());
        let overlap_key = self.protocol.as_ref().and_then(|p| p.overlap_key.clone());
        let mut retire_after = None;
        let (prior, check) = match self.current(web).await {
            Ok((old, check))
                if old.revision == m.revision && old.fingerprint == self.fingerprint =>
            {
                return web.backend.watermark(&[check]).await.map(|_| ())
            }
            Ok((old, check)) => {
                if old.enabled && m.enabled {
                    let now = std::time::SystemTime::now();
                    if old.retire_after.is_some_and(|t| now < t)
                        && (active_key != old.active_key || overlap_key != old.overlap_key)
                    {
                        return Err(Error::bad_parameter(
                            "prior assertions still require the overlapping signing key",
                        ));
                    }
                    retire_after = if active_key != old.active_key {
                        Some(now + std::time::Duration::from_secs(90))
                    } else {
                        old.retire_after
                    };
                }
                if old.enabled
                    && m.enabled
                    && active_key != old.active_key
                    && (active_key != old.overlap_key || overlap_key != old.active_key)
                {
                    return Err(Error::bad_parameter("publish next signing key before activation and retain the previous key during overlap"));
                }
                (old.revision, check)
            }
            Err(Error::NotFound(_)) => (0, Condition::Absent { key: key.clone() }),
            Err(e) => return Err(e),
        };
        if prior.checked_add(1) != Some(m.revision) {
            return Err(Error::already_exists(
                "downstream revision must advance by exactly one",
            ));
        }
        let event = self.event(
            if m.enabled {
                "saml.sp.published"
            } else {
                "saml.sp.disabled"
            },
            "owner-file",
        );
        let accepted = Accepted {
            revision: m.revision,
            enabled: m.enabled,
            fingerprint: self.fingerprint.clone(),
            active_key,
            overlap_key,
            retire_after,
            release: event.release_ref(),
        };
        publish(
            web,
            event,
            vec![check],
            vec![Mutation::Put(Item::new(key, encode(&accepted)?))],
        )
        .await
    }
    async fn fence(&self, web: &WebState) -> Result<Condition> {
        let (accepted, check) = self.current(web).await?;
        if !accepted.enabled
            || accepted.revision != self.manifest.revision
            || accepted.fingerprint != self.fingerprint
        {
            return Err(denied());
        }
        Ok(check)
    }
    fn spec(&self) -> Result<&ServiceProvider> {
        self.manifest.provider.as_ref().ok_or_else(denied)
    }
    fn protocol(&self) -> Result<&Protocol> {
        self.protocol.as_ref().ok_or_else(denied)
    }
    fn allows(&self, caller: &crate::Caller) -> bool {
        self.manifest.provider.as_ref().is_some_and(|p| {
            caller.context.connector_id() == p.connector
                && caller.context.federated_subject_binding().is_some()
                && p.allowed_roles
                    .iter()
                    .any(|r| caller.identity.roles.contains(r))
        })
    }
}
async fn publish(
    web: &WebState,
    event: AuditEvent,
    checks: Vec<Condition>,
    writes: Vec<Mutation>,
) -> Result<()> {
    let batch = Batch {
        operation_id: event.operation_id.clone(),
        checks: checks.clone(),
        writes,
    };
    web.audit
        .commit(AuditIntent::new(event, checks, None), batch)
        .await?;
    Ok(())
}

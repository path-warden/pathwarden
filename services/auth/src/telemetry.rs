//! Deployment-enrolled read-only Okta collection. The worker receives no AuthState,
//! RBAC controller, role mapper or writer. Every remote result must pass the store fence.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use pw_adminops::telemetry::{Policy, Scope, Store, Stream};
use pw_errs::{Error, Result};
use pw_okta_client::{telemetry::Reader, Credential, PublicJwk};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    cluster: String,
    tenant: String,
    integration: String,
    org_id: String,
    org_origin: String,
    app_ids: Vec<String>,
    client_id: String,
    private_key_env: String,
    public_jwk: PublicJwk,
    ca_cert_pem: Option<String>,
    #[serde(default = "default_retention")]
    retention_days: u64,
    #[serde(default = "default_interval")]
    interval_secs: u64,
    #[serde(default = "default_staleness")]
    stale_after_secs: u64,
}
fn default_retention() -> u64 {
    7
}
fn default_interval() -> u64 {
    60
}
fn default_staleness() -> u64 {
    900
}
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}
fn invalid() -> Error {
    Error::bad_parameter("invalid or non-independent Okta telemetry registration")
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::unavailable("invalid telemetry clock"))?
        .as_secs())
}
fn modulus(n: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(n.trim_end_matches('='))
        .map_err(|_| invalid())?;
    let first = bytes.iter().position(|&v| v != 0).ok_or_else(invalid)?;
    Ok(bytes[first..].to_vec())
}
struct Entry {
    scope: Scope,
    policy: Policy,
    client: Reader,
    apps: Vec<String>,
    interval: u64,
}
#[derive(Default)]
pub struct Registrations {
    entries: Vec<Arc<Entry>>,
    client_ids: BTreeSet<String>,
    moduli: BTreeSet<Vec<u8>>,
}
impl Registrations {
    pub fn parse(bytes: &[u8], cluster: &str) -> Result<Self> {
        Self::parse_with(bytes, cluster, |name| std::env::var(name).ok())
    }
    fn parse_with(
        bytes: &[u8],
        cluster: &str,
        resolve: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let registrations: Vec<Registration> =
            serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if registrations.len() > 32 {
            return Err(invalid());
        }
        let mut result = Self::default();
        let mut scopes = BTreeSet::new();
        for mut reg in registrations {
            reg.app_ids.sort_unstable();
            let scope = Scope::new(cluster, &reg.tenant, &reg.integration)?;
            if reg.cluster != cluster
                || !id(&reg.org_id)
                || !id(&reg.client_id)
                || reg.app_ids.is_empty()
                || reg.app_ids.len() > 32
                || !reg.app_ids.iter().all(|v| id(v))
                || reg.app_ids.windows(2).any(|pair| pair[0] == pair[1])
                || !(1..=30).contains(&reg.retention_days)
                || !(5..=3600).contains(&reg.interval_secs)
                || !(reg.interval_secs..=86_400).contains(&reg.stale_after_secs)
                || !scopes.insert((reg.tenant.clone(), reg.integration.clone()))
                || !result.client_ids.insert(reg.client_id.clone())
                || !result.moduli.insert(modulus(&reg.public_jwk.n)?)
                || !reg.private_key_env.starts_with("PATHWARD_TELEMETRY_KEY_")
                || !reg
                    .private_key_env
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(invalid());
            }
            let origin: reqwest::Url = reg.org_origin.parse().map_err(|_| invalid())?;
            if reg.org_origin != origin.origin().ascii_serialization() {
                return Err(invalid());
            }
            let fingerprint = hex::encode(Sha256::digest(
                serde_json::to_vec(&reg).map_err(|_| invalid())?,
            ));
            let pem = resolve(&reg.private_key_env)
                .ok_or_else(|| Error::bad_parameter("missing telemetry signing key"))?;
            let client = Reader::new(
                origin,
                Credential {
                    client_id: reg.client_id,
                    private_key_pem: pem.into_bytes(),
                    public_jwk: reg.public_jwk,
                },
                reg.ca_cert_pem.as_deref().map(str::as_bytes),
            )
            .map_err(|_| invalid())?;
            result.entries.push(Arc::new(Entry {
                scope,
                client,
                policy: Policy {
                    fingerprint,
                    retention_secs: reg.retention_days * 86_400,
                    stale_secs: reg.stale_after_secs,
                },
                apps: reg.app_ids,
                interval: reg.interval_secs,
            }));
        }
        Ok(result)
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn reserves_client(&self, id: &str) -> bool {
        self.client_ids.contains(id)
    }

    /// Compare only the public identity from existing owner-only workforce manifests,
    /// including both halves of writer registrations. Never copy their credentials into this reader.
    pub fn reject_workforce_reuse(&self, manifest: &str) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        #[derive(Deserialize)]
        struct Identity<'a> {
            client_id: &'a str,
            #[serde(borrow)]
            public_jwk: Rsa<'a>,
        }
        #[derive(Deserialize)]
        struct Rsa<'a> {
            n: &'a str,
        }
        #[derive(Deserialize)]
        struct Row<'a> {
            #[serde(flatten, borrow)]
            reader: Identity<'a>,
            #[serde(borrow)]
            writer: Option<Identity<'a>>,
        }
        let rows: Vec<Row<'_>> = serde_json::from_str(manifest).map_err(|_| invalid())?;
        for row in rows {
            for credential in std::iter::once(row.reader).chain(row.writer) {
                if self.reserves_client(credential.client_id)
                    || self.moduli.contains(&modulus(credential.public_jwk.n)?)
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
    pub async fn enroll(&self, store: &Store) -> Result<()> {
        for e in &self.entries {
            store.enroll(&e.scope, &e.policy).await?;
        }
        Ok(())
    }
    pub async fn run(self, store: Arc<Store>, shutdown: CancellationToken) -> Result<()> {
        let mut workers = JoinSet::new();
        for entry in self.entries {
            for stream in [Stream::Log, Stream::Inventory] {
                let entry = entry.clone();
                let store = store.clone();
                workers.spawn(async move {
                    loop {
                        let delay = match entry.tick(&store, &stream).await {
                            Ok(delay) => delay,
                            Err(_) => { tracing::warn!(tenant = %entry.scope.tenant, integration = %entry.scope.integration, "telemetry collection deferred"); entry.interval }
                        };
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                    }
                });
            }
        }
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => { workers.shutdown().await; Ok(()) }
            _ = workers.join_next(), if !workers.is_empty() => Err(Error::unavailable("telemetry worker stopped")),
        }
    }
}
impl Entry {
    async fn tick(&self, store: &Store, stream: &Stream) -> Result<u64> {
        let Some(work) = store.work(&self.scope, &self.policy).await? else {
            return Ok(self.interval);
        };
        let started = now()?;
        let last = match stream {
            Stream::Log => work.last_log,
            Stream::Inventory => work.last_inventory,
        };
        let remaining = last.saturating_add(self.interval).saturating_sub(started);
        if remaining > 0 {
            return Ok(remaining.min(self.interval));
        }
        match stream {
            Stream::Log => match self
                .client
                .logs(
                    work.cursor.as_deref(),
                    started.saturating_sub(self.policy.retention_secs),
                )
                .await
            {
                Ok(page) => store.commit_log(&self.scope, work, page, now()?).await?,
                Err(error) => {
                    store
                        .failure(&self.scope, work, Stream::Log, error.gap(), now()?)
                        .await?
                }
            },
            Stream::Inventory => match self.client.inventory(&self.apps).await {
                Ok(facts) => {
                    store
                        .commit_inventory(&self.scope, work, facts, now()?)
                        .await?
                }
                Err(error) => {
                    store
                        .failure(&self.scope, work, Stream::Inventory, error.gap(), now()?)
                        .await?
                }
            },
        }
        Ok(self.interval)
    }
}

#[cfg(test)]
mod tests;

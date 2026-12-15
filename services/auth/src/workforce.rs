//! Deployment-owned reader registrations. A remote operator can select the enrolled
//! reader, never a secret reference, token endpoint, CA, app, or destination URL.
use crate::AuthState;
use pw_adminops::okta::{self, schedule::ScanPolicy, Integration, IntegrationMode, IntegrationSource, Lifecycle};
use pw_errs::{Error, Result};
use pw_okta_client::{ClientConfig, Credential, OktaClient, PublicJwk};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    cluster: String,
    tenant: String,
    integration: String,
    org_id: String,
    org_origin: String,
    workforce_app_id: String,
    client_id: String,
    private_key_pem: String,
    public_jwk: PublicJwk,
    ca_cert_pem: Option<String>,
    interval_secs: Option<u64>,
    stale_after_secs: Option<u64>,
}

struct Reader {
    cluster: String,
    tenant: String,
    integration: String,
    org_id: String,
    client: OktaClient,
    policy: ScanPolicy,
}

#[derive(Default)]
pub struct Readers(Vec<Reader>);

impl Readers {
    /// Parse a server-side secret once. Building the clients performs no provider I/O.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let registrations: Vec<Registration> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid workforce reader configuration"))?;
        let mut readers = Vec::<Reader>::with_capacity(registrations.len());
        for r in registrations {
            if [&r.cluster, &r.tenant, &r.integration, &r.org_id]
                .iter()
                .any(|v| v.trim().is_empty())
                || readers.iter().any(|entry| {
                    entry.cluster == r.cluster
                        && entry.tenant == r.tenant
                        && entry.integration == r.integration
                })
            {
                return Err(Error::bad_parameter(
                    "missing or duplicate workforce reader scope",
                ));
            }
            let defaults = ScanPolicy::default();
            let policy = ScanPolicy {
                interval_secs: r.interval_secs.unwrap_or(defaults.interval_secs),
                stale_after_secs: r.stale_after_secs.unwrap_or(defaults.stale_after_secs),
            }.validate()?;
            let client = OktaClient::new(ClientConfig {
                origin: r
                    .org_origin
                    .parse()
                    .map_err(|_| Error::bad_parameter("invalid reader origin"))?,
                token_path: "/oauth2/v1/token".into(),
                workforce_app_id: r.workforce_app_id,
                reader: Credential {
                    client_id: r.client_id,
                    private_key_pem: r.private_key_pem.into_bytes(),
                    public_jwk: r.public_jwk,
                },
                writer: None,
                ca_cert_pem: r.ca_cert_pem.map(String::into_bytes),
                max_retries: 1,
                request_timeout: Duration::from_secs(10),
            })
            .map_err(|_| Error::bad_parameter("invalid scoped workforce reader"))?;
            readers.push(Reader {
                cluster: r.cluster,
                tenant: r.tenant,
                integration: r.integration,
                org_id: r.org_id,
                client,
                policy,
            });
        }
        Ok(Self(readers))
    }

    fn reader(&self, e: &Integration) -> Result<&Reader> {
        self.0
            .iter()
            .find(|r| {
                r.cluster == e.cluster
                    && r.tenant == e.tenant
                    && r.integration == e.integration_id
                    && r.org_id == e.org_id
                    && r.client.enrolled_scope()
                        == (e.org_origin.as_str(), e.workforce_app_id.as_str())
            })
            .ok_or_else(|| Error::access_denied("no reader registered for this enrollment"))
    }

    pub(crate) fn for_enrollment(&self, e: &Integration) -> Result<&OktaClient> {
        Ok(&self.reader(e)?.client)
    }

    pub(crate) fn scan_policy(&self, e: &Integration) -> Result<ScanPolicy> {
        Ok(self.reader(e)?.policy)
    }

    pub fn has_cluster(&self, cluster: &str) -> bool {
        self.0.iter().any(|r| r.cluster == cluster)
    }
}

impl Reader {
    async fn tick(&self, s: &AuthState) -> Result<Duration> {
        let discovery = Duration::from_secs(self.policy.interval_secs.min(30));
        let Some((e, _)) = okta::accepted_snapshot(&s.backend, &s.audit, &self.cluster, &self.tenant, &self.integration).await? else {
            return Ok(discovery);
        };
        if e.source != IntegrationSource::Managed || e.lifecycle != Lifecycle::Active
            || !e.enabled || e.active_revision.is_none() || e.mode == IntegrationMode::LoginOnly
            || !e.prerequisites.reader || !e.prerequisites.worker {
            return Ok(discovery);
        }
        let client = s.workforce_readers.for_enrollment(&e)?;
        let policy = e.prerequisites.scan_policy.unwrap_or_default().validate()?;
        let interval = Duration::from_secs(policy.interval_secs);
        okta::scan::scheduled(&s.backend, &s.audit, client, &e, interval).await?;
        Ok(interval.min(Duration::from_secs(30)))
    }
}

/// Each registered tenant progresses independently. Shutdown cancels even an in-flight
/// provider read; only a committed checkpoint is eligible to be resumed.
pub async fn run_scheduled(s: Arc<AuthState>, shutdown: CancellationToken) -> Result<()> {
    let mut workers = JoinSet::new();
    for (index, _) in s.workforce_readers.0.iter().enumerate().filter(|(_, r)| r.cluster == s.cluster) {
        let s = s.clone();
        workers.spawn(async move {
            let reader = &s.workforce_readers.0[index];
            let mut backoff = 1u64;
            loop {
                let delay = match reader.tick(&s).await {
                    Ok(delay) => { backoff = 1; delay }
                    Err(_) => {
                        // Provider details can contain PII. All externally visible status is redacted.
                        tracing::warn!(integration = %reader.integration, tenant = %reader.tenant, "workforce scan deferred");
                        let delay = Duration::from_secs(backoff);
                        backoff = (2 * backoff).min(60);
                        delay
                    }
                };
                tokio::time::sleep(delay).await;
            }
        });
    }
    tokio::select! {
        biased;
        _ = shutdown.cancelled() => { workers.shutdown().await; Ok(()) }
        _ = workers.join_next(), if !workers.is_empty() => Err(Error::unavailable("workforce scheduler worker stopped")),
    }
}

//! Independent Microsoft public-cloud application reader. No URL from login, directory
//! attributes or a caller selects a credential destination. Only Graph GET and token POST.
use crate::AuthState;
use pw_adminops::workforce::{Enrollment, List, Mode, Scope, Store};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
mod scan;
#[cfg(test)]
mod tests;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ListBinding {
    id: String,
    title: String,
    roles: Vec<String>,
    external_id: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    cluster: String,
    tenant: String,
    integration: String,
    connector: String,
    issuer: String,
    service_principal_id: String,
    client_id: String,
    client_secret_env: String,
    list_bindings: Vec<ListBinding>,
    interval_secs: u64,
    stale_after_secs: u64,
}
#[derive(Clone)]
struct Reader {
    config: Registration,
    scope: Scope,
    graph: String,
    token_url: String,
    secret: String,
    http: reqwest::Client,
    fingerprint: String,
}
#[derive(Default, Clone)]
pub struct Readers(Vec<Arc<Reader>>);
fn guid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
impl Readers {
    pub fn parse(bytes: &[u8], cluster: &str) -> Result<Self> {
        let configs: Vec<Registration> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid Entra owner file"))?;
        if configs.len() > 32 {
            return Err(Error::bad_parameter("too many workforce readers"));
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .timeout(Duration::from_secs(12))
            .build()
            .map_err(|_| Error::unavailable("cannot initialize Graph client"))?;
        let mut readers = Vec::new();
        let mut seen = BTreeSet::new();
        for c in configs {
            if c.cluster != cluster
                || !guid(&c.tenant)
                || !guid(&c.service_principal_id)
                || !guid(&c.client_id)
                || c.list_bindings.is_empty()
                || c.list_bindings.len() > 50
                || !(5..=3600).contains(&c.interval_secs)
                || !(c.interval_secs..=86_400).contains(&c.stale_after_secs)
                || !seen.insert((c.tenant.clone(), c.integration.clone()))
            {
                return Err(Error::bad_parameter(
                    "invalid or duplicate Entra registration",
                ));
            }
            let mut groups = BTreeSet::new();
            if c.list_bindings
                .iter()
                .any(|b| !guid(&b.external_id) || !groups.insert(&b.external_id))
            {
                return Err(Error::bad_parameter("invalid Graph group binding"));
            }
            if ![
                format!("https://login.microsoftonline.com/{}/v2.0", c.tenant),
                format!("https://sts.windows.net/{}/", c.tenant),
            ]
            .contains(&c.issuer)
            {
                return Err(Error::bad_parameter("login issuer outside enrolled tenant"));
            }
            let secret = std::env::var(&c.client_secret_env)
                .map_err(|_| Error::bad_parameter("Entra workforce secret unavailable"))?;
            if secret.is_empty() {
                return Err(Error::bad_parameter("empty Entra workforce secret"));
            }
            let token_url = format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                c.tenant
            );
            readers.push(Arc::new(Reader::new(
                c,
                http.clone(),
                secret,
                "https://graph.microsoft.com".into(),
                token_url,
            )?));
        }
        Ok(Self(readers))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn enrollments(&self) -> impl Iterator<Item = (Enrollment, &str, &str)> {
        self.0.iter().map(|r| {
            (
                r.enrollment(),
                r.fingerprint.as_str(),
                r.config.client_id.as_str(),
            )
        })
    }
}
impl Reader {
    fn new(
        config: Registration,
        http: reqwest::Client,
        secret: String,
        graph: String,
        token_url: String,
    ) -> Result<Self> {
        let scope = Scope {
            cluster: config.cluster.clone(),
            tenant: config.tenant.clone(),
            integration: config.integration.clone(),
        };
        let fingerprint = hex::encode(Sha256::digest(
            serde_json::to_vec(&config).map_err(|_| Error::internal("encode reader binding"))?,
        ));
        Ok(Self {
            config,
            scope,
            graph,
            token_url,
            secret,
            http,
            fingerprint,
        })
    }
    fn enrollment(&self) -> Enrollment {
        Enrollment {
            scope: self.scope.clone(),
            connector: self.config.connector.clone(),
            issuer: self.config.issuer.clone(),
            mode: Mode::Entra,
            lists: self
                .config
                .list_bindings
                .iter()
                .map(|b| List {
                    id: b.id.clone(),
                    title: b.title.clone(),
                    roles: b.roles.clone(),
                })
                .collect(),
        }
    }
    fn url(&self, path: &str) -> Result<reqwest::Url> {
        reqwest::Url::parse(&format!("{}{path}", self.graph))
            .map_err(|_| Error::bad_parameter("invalid registered Graph query"))
    }
    fn continuation(&self, path: &str, link: &str) -> Result<reqwest::Url> {
        let url =
            reqwest::Url::parse(link).map_err(|_| Error::bad_parameter("invalid Graph cursor"))?;
        if link.len() > 8192
            || url.origin() != self.url(path)?.origin()
            || url.path() != path
            || url.username() != ""
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::access_denied(
                "Graph continuation outside original query",
            ));
        }
        Ok(url)
    }
}
pub async fn run_scheduled(state: Arc<AuthState>, shutdown: CancellationToken) -> Result<()> {
    let mut jobs = tokio::task::JoinSet::new();
    for r in &state.entra_workforce.0 {
        let r = r.clone();
        let state = state.clone();
        let shutdown = shutdown.clone();
        jobs.spawn(async move {
        let sync=scan::Sync::new(state.backend.clone(),state.audit.clone());loop {
            tokio::select!{_ = shutdown.cancelled()=>return, result=sync.run(&r)=>if let Err(err)=result{tracing::warn!(integration=%r.scope.integration,category=%err.http_status(),"Entra workforce observation not published");}}
            tokio::select!{_ = shutdown.cancelled()=>return,_=tokio::time::sleep(Duration::from_secs(r.config.interval_secs))=>{}}
        }
    });
    }
    while let Some(job) = jobs.join_next().await {
        job.map_err(|_| Error::unavailable("Entra workforce reader stopped"))?;
    }
    Ok(())
}

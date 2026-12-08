//! On-demand directory evidence for already verified protocol subjects. No membership cache.
use crate::registry::{ResolvedConnectorSecrets, ResolvedSecret};
use crate::resource::SecretRef;
use pw_errs::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::BTreeSet, time::Duration};
use tokio::sync::Semaphore;

pub mod entra;
pub mod workspace;

pub const GROUP_CLAIM: &str = "directory_groups";

#[derive(schemars::JsonSchema)]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DirectorySpec {
    pub provider: DirectoryProvider,
    /// Only these identifiers can enter mapping or credential release; never copy a tenant roster.
    pub allowed_groups: BTreeSet<String>,
}

#[derive(schemars::JsonSchema)]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DirectoryProvider {
    Entra(entra::EntraSpec),
    Workspace(workspace::WorkspaceSpec),
}

impl DirectorySpec {
    pub fn credential(&self) -> &SecretRef {
        match &self.provider {
            DirectoryProvider::Entra(e) => e.credential(),
            DirectoryProvider::Workspace(w) => w.credential(),
        }
    }
    pub fn validate(&self, issuer: &str, saml: bool) -> Result<()> {
        self.credential().validate_env()?;
        if self.allowed_groups.is_empty()
            || self.allowed_groups.len() > 32
            || self.allowed_groups.iter().any(|s| {
                s.is_empty() || s.len() > 256 || s.trim() != s || s.chars().any(char::is_control)
            })
        {
            return Err(Error::bad_parameter(
                "directory requires 1–32 bounded group identifiers to project",
            ));
        }
        match &self.provider {
            DirectoryProvider::Entra(e) => e.validate(issuer, saml),
            DirectoryProvider::Workspace(w) => w.validate(issuer, saml),
        }
    }
}

/// Input only after signature, issuer, audience and transaction correlation verification.
#[derive(Clone, Copy)]
pub enum VerifiedInput<'a> {
    Oidc(&'a serde_json::Value),
    Saml(&'a opensaml::Attributes),
}

pub struct DirectoryResolver {
    spec: DirectorySpec,
    credential: ResolvedSecret,
    http: DirectoryHttp,
    slots: Semaphore,
}

impl DirectoryResolver {
    pub fn build(
        spec: Option<&DirectorySpec>,
        secrets: &ResolvedConnectorSecrets,
    ) -> Result<Option<Self>> {
        spec.map(|spec| {
            Ok(Self {
                spec: spec.clone(),
                credential: secrets
                    .get("directory_credential")
                    .ok_or_else(|| Error::bad_parameter("missing directory credential"))?
                    .clone(),
                http: DirectoryHttp::new(false)?,
                slots: Semaphore::new(8),
            })
        })
        .transpose()
    }

    pub async fn resolve(&self, input: VerifiedInput<'_>) -> Result<Vec<String>> {
        let _slot = self
            .slots
            .try_acquire()
            .map_err(|_| Error::unavailable("directory resolver busy"))?;
        let mut groups = tokio::time::timeout(Duration::from_secs(15), async {
            match &self.spec.provider {
                DirectoryProvider::Entra(e) => {
                    e.groups(&self.http, self.credential.expose(), input).await
                }
                DirectoryProvider::Workspace(w) => {
                    w.groups(&self.http, self.credential.expose(), input).await
                }
            }
        })
        .await
        .map_err(|_| Error::unavailable("directory deadline exceeded"))??;
        groups.retain(|g| self.spec.allowed_groups.contains(g));
        groups.sort_unstable();
        groups.dedup();
        Ok(groups)
    }
}

/// Dedicated non-redirecting client. A failed page never yields a partial result. Error messages
/// deliberately do not include a request URL, upstream response, subject or bearer credential.
struct DirectoryHttp(reqwest::Client);
impl DirectoryHttp {
    fn new(test_mode: bool) -> Result<Self> {
        let builder = reqwest::Client::builder()
            .https_only(!(cfg!(test) && test_mode))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(5));
        let client = crate::oidc::with_deployment_roots(builder)?
            .build()
            .map_err(|_| Error::internal("build directory client"))?;
        Ok(Self(client))
    }
    fn get(&self, url: reqwest::Url) -> reqwest::RequestBuilder {
        self.0.get(url)
    }
    fn post(&self, url: reqwest::Url) -> reqwest::RequestBuilder {
        self.0.post(url)
    }
    async fn json<T: DeserializeOwned>(&self, request: reqwest::RequestBuilder) -> Result<T> {
        const LIMIT: usize = 256 * 1024;
        let mut response = request
            .send()
            .await
            .map_err(|_| Error::unavailable("directory request failed"))?;
        match response.status().as_u16() {
            200 => (),
            429 => return Err(Error::unavailable("directory rate limited")),
            500..=599 => return Err(Error::unavailable("directory unavailable")),
            _ => {
                return Err(Error::access_denied(
                    "directory credential or request rejected",
                ))
            }
        }
        if response.content_length().is_some_and(|n| n > LIMIT as u64) {
            return Err(Error::access_denied("directory page exceeds bound"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::unavailable("incomplete directory page"))?
        {
            if chunk.len() > LIMIT - bytes.len() {
                return Err(Error::access_denied("directory page exceeds bound"));
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::access_denied("malformed directory page"))
    }
}

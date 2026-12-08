use super::super::Integration;
use pw_errs::{Error, Result};
use pw_okta_client::{AppAssignmentWriter, ClientConfig, Credential, PublicJwk};
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialRegistration {
    client_id: String,
    private_key_pem: String,
    public_jwk: PublicJwk,
}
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
    writer: CredentialRegistration,
    allowed_apps: Vec<String>,
    allowed_groups: Vec<String>,
}
struct Entry {
    cluster: String,
    tenant: String,
    integration: String,
    org_id: String,
    writer: AppAssignmentWriter,
}
#[derive(Default)]
pub struct Writers(Vec<Entry>);
impl Writers {
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let rs: Vec<Registration> = serde_json::from_slice(bytes)
            .map_err(|_| Error::bad_parameter("invalid workforce writer configuration"))?;
        let mut out = Vec::with_capacity(rs.len());
        for r in rs {
            if [&r.cluster, &r.tenant, &r.integration, &r.org_id]
                .iter()
                .any(|v| v.trim().is_empty())
                || out.iter().any(|e: &Entry| {
                    e.cluster == r.cluster && e.tenant == r.tenant && e.integration == r.integration
                })
            {
                return Err(Error::bad_parameter(
                    "missing or duplicate workforce writer scope",
                ));
            }
            let writer = AppAssignmentWriter::from_config(ClientConfig {
                origin: r
                    .org_origin
                    .parse()
                    .map_err(|_| Error::bad_parameter("invalid writer origin"))?,
                token_path: "/oauth2/v1/token".into(),
                workforce_app_id: r.workforce_app_id,
                reader: Credential {
                    client_id: r.client_id,
                    private_key_pem: r.private_key_pem.into_bytes(),
                    public_jwk: r.public_jwk,
                },
                writer: Some(Credential {
                    client_id: r.writer.client_id,
                    private_key_pem: r.writer.private_key_pem.into_bytes(),
                    public_jwk: r.writer.public_jwk,
                }),
                ca_cert_pem: r.ca_cert_pem.map(String::into_bytes),
                max_retries: 1,
                request_timeout: Duration::from_secs(10),
            })
            .map_err(|_| Error::bad_parameter("invalid scoped workforce writer"))?
            .with_allowed_targets(r.allowed_apps, r.allowed_groups);
            out.push(Entry {
                cluster: r.cluster,
                tenant: r.tenant,
                integration: r.integration,
                org_id: r.org_id,
                writer,
            });
        }
        Ok(Self(out))
    }
    /// Local deployment scopes only; secret material never leaves the registry.
    pub fn scopes<'a>(&'a self, cluster: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0.iter().filter(move |r| r.cluster == cluster)
            .map(|r| (r.tenant.as_str(), r.integration.as_str()))
    }
    pub fn for_enrollment(&self, e: &Integration) -> Result<&AppAssignmentWriter> {
        self.0
            .iter()
            .find(|r| {
                r.cluster == e.cluster
                    && r.tenant == e.tenant
                    && r.integration == e.integration_id
                    && r.org_id == e.org_id
                    && r.writer.enrolled_scope()
                        == (e.org_origin.as_str(), e.workforce_app_id.as_str())
            })
            .map(|r| &r.writer)
            .ok_or_else(|| Error::access_denied("no writer registered for this enrollment"))
    }
}

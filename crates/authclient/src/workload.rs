//! Typed definition administration over the existing authenticated Auth transport.
//! Registry revisions are opaque; replacing or deleting requires one obtained from Auth.

use super::Client;
use http::Method;
use pw_errs::{Error, Result};
use pw_rbac::workload::{validate_name, WorkloadIdentityDefinition};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const COLLECTION: &str = "/auth/v1/workload/identities";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredDefinition {
    pub definition: WorkloadIdentityDefinition,
    pub revision: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplaceDefinition {
    pub expected_revision: String,
    pub definition: WorkloadIdentityDefinition,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDefinition {
    pub expected_revision: String,
}

fn path(name: &str) -> Result<String> {
    validate_name(name)?;
    Ok(format!("{COLLECTION}/{name}"))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|err| Error::unavailable(format!("invalid workload registry response: {err}")))
}

impl Client {
    async fn workload_mutation<T: Serialize>(
        &self,
        method: Method,
        path: &str,
        data: &T,
    ) -> Result<Vec<u8>> {
        let body = serde_json::to_vec(data)
            .map_err(|err| Error::bad_parameter(format!("workload definition encode: {err}")))?;
        self.do_with_headers(method, path, &body, &[("content-type", "application/json")])
            .await?
            .into_result()
    }

    pub async fn create_workload_definition(
        &self,
        definition: &WorkloadIdentityDefinition,
    ) -> Result<StoredDefinition> {
        decode(
            &self
                .workload_mutation(Method::POST, COLLECTION, definition)
                .await?,
        )
    }

    pub async fn get_workload_definition(&self, name: &str) -> Result<StoredDefinition> {
        decode(
            &self
                .do_req(Method::GET, &path(name)?, &[])
                .await?
                .into_result()?,
        )
    }

    pub async fn list_workload_definitions(&self) -> Result<Vec<StoredDefinition>> {
        decode(
            &self
                .do_req(Method::GET, COLLECTION, &[])
                .await?
                .into_result()?,
        )
    }

    pub async fn replace_workload_definition(
        &self,
        name: &str,
        replacement: &ReplaceDefinition,
    ) -> Result<StoredDefinition> {
        decode(
            &self
                .workload_mutation(Method::PUT, &path(name)?, replacement)
                .await?,
        )
    }

    pub async fn delete_workload_definition(
        &self,
        name: &str,
        deletion: &DeleteDefinition,
    ) -> Result<()> {
        self.workload_mutation(Method::DELETE, &path(name)?, deletion)
            .await?;
        Ok(())
    }
}

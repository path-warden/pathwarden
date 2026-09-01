//! Root-provided SSO/OIDC connectors for leaves (Requirement 17).
//!
//! In the federation model the root administers the org's SSO/OIDC integrations and provisions them
//! *to* its leaves; a leaf need not own an IdP relationship. These operations persist an OIDC
//! connector config on a cluster (the leaf) keyed by connector name. The config is stored opaquely as
//! validated JSON — its schema is the web console's `OidcConnector` — so this core stays independent
//! of the web service. A leaf's web login lists and uses whatever connectors are stored here.

use pw_backend::{Backend, Item};
use pw_errs::{Error, Result};
use std::sync::Arc;

const SSO_PREFIX: &str = "/sso/connectors/";
const SSO_END: &str = "/sso/connectors0";

fn connector_key(name: &str) -> String {
    format!("{SSO_PREFIX}{name}")
}

/// Provision (create-or-replace) an OIDC connector config on the cluster (Requirement 17.1). The
/// config must be well-formed JSON — garbage is rejected fail-closed, never stored.
pub async fn put_connector(
    backend: &Arc<dyn Backend>,
    name: &str,
    config_json: &str,
) -> Result<()> {
    if name.is_empty() || name.contains('/') {
        return Err(Error::bad_parameter(
            "connector name must be non-empty and contain no '/'",
        ));
    }
    serde_json::from_str::<serde_json::Value>(config_json)
        .map_err(|e| Error::bad_parameter(format!("connector config json: {e}")))?;
    backend
        .put(Item::new(
            connector_key(name),
            config_json.as_bytes().to_vec(),
        ))
        .await?;
    Ok(())
}

/// The stored config JSON for a connector, or `None`.
pub async fn get_connector(backend: &Arc<dyn Backend>, name: &str) -> Result<Option<String>> {
    match backend.get(&connector_key(name)).await {
        Ok(item) => {
            Ok(Some(String::from_utf8(item.value).map_err(|e| {
                Error::internal(format!("connector config utf8: {e}"))
            })?))
        }
        Err(Error::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Remove a connector (Requirement 17.1).
pub async fn delete_connector(backend: &Arc<dyn Backend>, name: &str) -> Result<()> {
    backend.delete(&connector_key(name)).await
}

/// The names of all provisioned connectors, ascending.
pub async fn list_connectors(backend: &Arc<dyn Backend>) -> Result<Vec<String>> {
    let items = backend.get_range(SSO_PREFIX, SSO_END, 0).await?;
    Ok(items
        .into_iter()
        .filter_map(|i| i.key.strip_prefix(SSO_PREFIX).map(str::to_string))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    #[tokio::test]
    async fn put_get_list_delete_connector_roundtrip() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        assert!(get_connector(&backend, "okta").await?.is_none());

        let cfg = r#"{"issuer":"https://okta.example.com","client_id":"abc","client_secret":"s","roles":["viewer"]}"#;
        put_connector(&backend, "okta", cfg).await?;
        assert_eq!(get_connector(&backend, "okta").await?.as_deref(), Some(cfg));
        assert_eq!(list_connectors(&backend).await?, vec!["okta".to_string()]);

        // Create-or-replace is idempotent.
        let cfg2 = r#"{"issuer":"https://okta.example.com","client_id":"abc2","client_secret":"s","roles":[]}"#;
        put_connector(&backend, "okta", cfg2).await?;
        assert_eq!(
            get_connector(&backend, "okta").await?.as_deref(),
            Some(cfg2)
        );

        delete_connector(&backend, "okta").await?;
        assert!(list_connectors(&backend).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn rejects_bad_json_and_bad_names() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        assert!(put_connector(&backend, "okta", "not json").await.is_err());
        assert!(put_connector(&backend, "", "{}").await.is_err());
        assert!(put_connector(&backend, "a/b", "{}").await.is_err());
        // Nothing was stored.
        assert!(list_connectors(&backend).await?.is_empty());
        Ok(())
    }
}

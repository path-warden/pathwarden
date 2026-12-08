//! Typed, revisioned SSO connector resources persisted for live registry activation.

use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::{Backend, Batch, Condition, Item, Mutation};
use pw_errs::{Error, Result};
use pw_sso::registry::{ConnectorStore, StoredConnector, SSO_CONNECTOR_PREFIX};
use pw_sso::resource::{SsoConnectorResource, SsoConnectorSummary};
use std::collections::BTreeSet;
use std::sync::Arc;

fn connector_key(name: &str) -> String {
    format!("{SSO_CONNECTOR_PREFIX}{name}")
}

pub async fn put_connector(
    backend: &Arc<dyn Backend>,
    resource: &SsoConnectorResource,
    existing_roles: &BTreeSet<String>,
    audit: &Arc<dyn Log>,
    actor: &str,
    context: crate::OperationContext,
) -> Result<SsoConnectorResource> {
    let operation_id = &context.operation_id;
    let mut checks = context.checks;
    checks.push(Condition::Absent { key: candidate::head_key(&resource.name) });
    resource.validate(existing_roles)?;
    let key = connector_key(&resource.name);
    let (check, next_revision) = match ConnectorStore::new(backend.clone(), audit.clone())?
        .get(&resource.name, existing_roles)
        .await?
    {
        Some(current) => {
            if current.managed_owner.is_some() {
                return Err(Error::access_denied("managed connector is owned by Okta lifecycle"));
            }
            if current.resource.revision != resource.revision {
                return Err(Error::already_exists(format!(
                    "connector '{}' revision changed",
                    resource.name
                )));
            }
            (
                current.check,
                current
                    .resource
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| Error::bad_parameter("connector revision exhausted"))?,
            )
        }
        None => {
            if resource.revision != 0 {
                return Err(Error::bad_parameter(
                    "new connector resource revision must be zero",
                ));
            }
            (Condition::Absent { key: key.clone() }, 1)
        }
    };
    let mut replacement = resource.clone();
    replacement.revision = next_revision;
    let event = AuditEvent::new("sso.connector_provisioned")
        .with("actor", actor)
        .with("connector", &replacement.name)
        .with("revision", replacement.revision.to_string())
        .for_operation(operation_id, "commit");
    let stored = StoredConnector {
        resource: replacement.clone(),
        release_ref: event.release_ref(),
        managed_owner: None,
        material_digest: None,
    };
    let value =
        serde_json::to_vec(&stored).map_err(|_| Error::internal("serialize connector envelope"))?;
    checks.push(check);
    audit
        .commit(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: format!("{operation_id}:state"),
                checks,
                writes: vec![Mutation::Put(Item::new(key, value))],
            },
        )
        .await?;
    Ok(replacement)
}

pub async fn get_connector(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    name: &str,
    existing_roles: &BTreeSet<String>,
) -> Result<Option<SsoConnectorResource>> {
    Ok(ConnectorStore::new(backend.clone(), audit.clone())?
        .get(name, existing_roles)
        .await?
        .map(|a| a.resource))
}

pub async fn delete_connector(
    backend: &Arc<dyn Backend>,
    name: &str,
    revision: u64,
    existing_roles: &BTreeSet<String>,
    audit: &Arc<dyn Log>,
    actor: &str,
    context: crate::OperationContext,
) -> Result<()> {
    let operation_id = &context.operation_id;
    let mut checks = context.checks;
    checks.push(Condition::Absent { key: candidate::head_key(name) });
    let key = connector_key(name);
    let current = ConnectorStore::new(backend.clone(), audit.clone())?
        .get(name, existing_roles)
        .await?
        .ok_or_else(|| Error::not_found("connector not found"))?;
    if current.managed_owner.is_some() {
        return Err(Error::access_denied("managed connector is owned by Okta lifecycle"));
    }
    if current.resource.revision != revision {
        return Err(Error::already_exists(format!(
            "connector '{name}' revision changed"
        )));
    }
    let event = AuditEvent::new("sso.connector_removed")
        .with("actor", actor)
        .with("connector", name)
        .with("revision", revision.to_string())
        .for_operation(operation_id, "safety");
    let release = event.release_ref();
    checks.push(current.check.clone());
    audit
        .stage(
            AuditIntent::new(event, checks.clone(), None),
            Batch {
                operation_id: format!("{operation_id}:state"),
                checks,
                writes: vec![Mutation::Delete {
                    key,
                    expected_revision: Some(current.check_revision()),
                }],
            },
        )
        .await?;
    audit.accept(&release).await?;
    Ok(())
}

trait RevisionOf {
    fn check_revision(&self) -> String;
}
impl RevisionOf for pw_sso::registry::ConnectorAuthority {
    fn check_revision(&self) -> String {
        match &self.check {
            Condition::Revision { revision, .. } => revision.clone(),
            _ => String::new(),
        }
    }
}

pub async fn list_connectors(
    backend: &Arc<dyn Backend>,
    audit: &Arc<dyn Log>,
    existing_roles: &BTreeSet<String>,
) -> Result<Vec<SsoConnectorSummary>> {
    Ok(ConnectorStore::new(backend.clone(), audit.clone())?
        .list(existing_roles)
        .await?
        .into_iter()
        .map(|a| a.resource.summary())
        .collect())
}

/// Candidate lifecycle controller shared by web and command-line adapters.
/// The controller never accepts an operator identity from a request; `actor` is
/// captured by the authenticated adapter and is bound into every transaction.
pub mod candidate;

#[cfg(test)]
mod tests {
    use super::*;
    use pw_audit::BackendLog;
    use pw_backend::MemoryBackend;
    use pw_test_support::TestResult;

    fn resource() -> TestResult<SsoConnectorResource> {
        Ok(serde_json::from_str(
            r#"{
            "schema_version":1,"name":"okta","revision":0,"kind":"oidc",
            "issuer":"https://idp.example.com","client_id":"client","client_secret":"secret",
            "redirect_uri":"https://proxy.example.com/callback",
            "mappings":[{"claim":"groups","value":"readers","roles":["viewer"]}]
        }"#,
        )?)
    }

    #[tokio::test]
    async fn publication_is_accepted_and_raw_rows_are_denied() -> TestResult {
        let backend: Arc<dyn Backend> = MemoryBackend::new();
        let audit: Arc<dyn Log> = Arc::new(BackendLog::new(backend.clone()));
        let roles = ["viewer".to_string()].into_iter().collect();
        let created = put_connector(
            &backend,
            &resource()?,
            &roles,
            &audit,
            "test",
            crate::OperationContext { operation_id: "put".to_owned(), checks: Vec::new() },
        )
        .await?;
        let mut stale = created.clone();
        stale.revision = 0;
        assert!(put_connector(
            &backend,
            &stale,
            &roles,
            &audit,
            "test",
            crate::OperationContext { operation_id: "stale".to_owned(), checks: Vec::new() },
        )
        .await
        .is_err());
        assert_eq!(list_connectors(&backend, &audit, &roles).await?.len(), 1);
        backend
            .put(Item::new(
                format!("{SSO_CONNECTOR_PREFIX}raw"),
                b"{}".to_vec(),
            ))
            .await?;
        assert!(get_connector(&backend, &audit, "raw", &roles)
            .await
            .is_err());
        Ok(())
    }
}

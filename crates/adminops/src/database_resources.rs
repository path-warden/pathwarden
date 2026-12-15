//! Shared database-resource mutations.

use pw_audit::Log;
use pw_backend::Condition;
use pw_database::{
    DatabaseResource, DatabaseResourceStore, DatabaseResourceUpdateRequest, StoredDatabaseResource,
};
use std::sync::Arc;
use pw_errs::Result;
pub async fn create(
    store: &DatabaseResourceStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    resource: DatabaseResource,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<StoredDatabaseResource> {
    store
        .create_audited(resource, audit.clone(), actor, operation_id, checks)
        .await
}

pub async fn update(
    store: &DatabaseResourceStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
    revision: &str,
    resource: DatabaseResource,
    context: crate::OperationContext,
) -> Result<StoredDatabaseResource> {
    store
        .update_audited(DatabaseResourceUpdateRequest {
            name,
            expected_revision: revision,
            replacement: resource,
            audit: audit.clone(),
            actor,
            operation_id: &context.operation_id,
            checks: context.checks,
        })
        .await
}

pub async fn disable(
    store: &DatabaseResourceStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
    revision: &str,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<StoredDatabaseResource> {
    store
        .disable_audited(name, revision, audit.clone(), actor, operation_id, checks)
        .await
}

pub async fn delete(
    store: &DatabaseResourceStore,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
    revision: &str,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<()> {
    store
        .delete_audited(name, revision, audit.clone(), actor, operation_id, checks)
        .await
}

pub async fn list(store: &DatabaseResourceStore) -> Result<Vec<StoredDatabaseResource>> {
    store.list().await
}

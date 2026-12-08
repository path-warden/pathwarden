//! Unified role operations (specs/resources-console; Requirement 9): create/list/delete an RBAC role
//! over a shared [`RoleStore`], used identically by the CLI (`/auth/v1/roles`) and the web console
//! (`/admin/v1/roles`). The audit event is emitted here so both doors record it identically.

use pw_audit::{AuditEvent, AuditIntent, Log};
use pw_backend::Condition;
use pw_errs::Result;
use pw_rbac::{Role, RoleStore, StoredRole};
use std::sync::Arc;

pub async fn create(
    roles: &Arc<dyn RoleStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    role: Role,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<()> {
    role.validate()?;
    let name = role.name.clone();
    let event = AuditEvent::new("role.created")
        .with("role", &name)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    let mut intent_checks = checks;
    intent_checks.push(Condition::Absent {
        key: format!("/roles/{name}"),
    });
    let intent = AuditIntent::new(event, intent_checks, None);
    roles.put_audited(role, audit.clone(), intent).await?;
    Ok(())
}

/// Create-or-replace an editable role — an idempotent **atomic** upsert (the store's `put` is a
/// single backend write, so concurrent re-pushes cannot race the way a get→delete→create dance would).
/// Audits `role.upserted`. Used by root→leaf federation admin, where re-pushing the same role must
/// never spuriously fail.
pub async fn put(
    roles: &Arc<dyn RoleStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    role: Role,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<()> {
    let name = role.name.clone();
    let event = AuditEvent::new("role.upserted")
        .with("role", &name)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    roles
        .put_audited(role, audit.clone(), AuditIntent::new(event, checks, None))
        .await?;
    Ok(())
}
/// Publish a role and consume a delegated action in the same audited transaction.
pub async fn put_approved(
    roles: &Arc<dyn RoleStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    role: Role,
    operation_id: &str,
    checks: Vec<Condition>,
    approval: crate::actions::AdmittedSpend,
) -> Result<()> {
    let name = role.name.clone();
    let event = AuditEvent::new("role.upserted")
        .with("role", &name)
        .with("actor", actor)
        .with("delegated", "admin")
        .for_operation(operation_id, "commit");
    roles
        .put_audited_with_approval(
            role,
            audit.clone(),
            AuditIntent::new(event, checks, None),
            Some(approval.into_admin_fence(actor, operation_id)?),
        )
        .await?;
    Ok(())
}

/// List every role.
pub async fn list(roles: &Arc<dyn RoleStore>) -> Result<Vec<StoredRole>> {
    roles.list().await
}

/// Delete a role (the store rejects deleting an immutable role). Audits `role.deleted`.
pub async fn delete(
    roles: &Arc<dyn RoleStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    name: &str,
    operation_id: &str,
    checks: Vec<Condition>,
) -> Result<()> {
    let event = AuditEvent::new("role.deleted")
        .with("role", name)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    roles
        .delete_audited(name, audit.clone(), AuditIntent::new(event, checks, None))
        .await?;
    Ok(())
}

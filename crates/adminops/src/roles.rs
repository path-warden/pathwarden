//! Unified role operations (specs/resources-console; Requirement 9): create/list/delete an RBAC role
//! over a shared [`RoleStore`], used identically by the CLI (`/auth/v1/roles`) and the web console
//! (`/admin/v1/roles`). The audit event is emitted here so both doors record it identically.

use pw_audit::{AuditEvent, Log};
use pw_errs::{Error, Result};
use pw_rbac::{Role, RoleStore, StoredRole};
use std::sync::Arc;

/// Create an editable role, rejecting a duplicate name (409). Audits `role.created`.
pub async fn create(
    roles: &Arc<dyn RoleStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    role: Role,
) -> Result<()> {
    // Reject a structurally invalid role (e.g. session_ttl == 0) at the door, before persistence
    // (specs/per-session-mfa-and-ttl; REQ-126).
    role.validate()?;
    if roles.get(&role.name).await?.is_some() {
        return Err(Error::already_exists(format!(
            "role '{}' already exists",
            role.name
        )));
    }
    let name = role.name.clone();
    roles.put(role).await?;
    let _ = audit
        .emit(
            AuditEvent::new("role.created")
                .with("role", &name)
                .with("actor", actor),
        )
        .await;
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
) -> Result<()> {
    let name = role.name.clone();
    roles.put(role).await?;
    let _ = audit
        .emit(
            AuditEvent::new("role.upserted")
                .with("role", &name)
                .with("actor", actor),
        )
        .await;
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
) -> Result<()> {
    roles.delete(name).await?;
    let _ = audit
        .emit(
            AuditEvent::new("role.deleted")
                .with("role", name)
                .with("actor", actor),
        )
        .await;
    Ok(())
}

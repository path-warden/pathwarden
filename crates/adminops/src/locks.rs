//! Unified lock operations (specs/resources-console; Requirement 9): create/delete/list user locks
//! over a shared [`LockStore`], used by both the CLI (`/auth/v1/locks`) and the web console
//! (`/admin/v1/locks`). Both doors now support a TTL (the web door previously did not — a drift this
//! unification removes).

use pw_audit::{events, AuditEvent, AuditIntent, Log};
use pw_errs::{Error, Result};
use pw_locks::{Lock, LockStore};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
pub async fn create(
    locks: &Arc<dyn LockStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    target: &str,
    reason: &str,
    ttl_secs: u64,
    operation_id: &str,
    checks: Vec<pw_backend::Condition>,
) -> Result<()> {
    if target.trim().is_empty() {
        return Err(Error::bad_parameter("lock target is required"));
    }
    let expires_at = if ttl_secs == 0 {
        None
    } else {
        Some(SystemTime::now() + Duration::from_secs(ttl_secs))
    };
    let lock = Lock {
        target: target.to_string(),
        reason: reason.to_string(),
        expires_at,
    };
    let event = AuditEvent::new(events::LOCK_CREATED)
        .with("target", target)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    locks
        .create_audited(lock, audit.clone(), AuditIntent::new(event, checks, None))
        .await?;
    Ok(())
}

/// Remove a lock. Audits `LOCK_DELETED`.
pub async fn delete(
    locks: &Arc<dyn LockStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    target: &str,
    operation_id: &str,
    checks: Vec<pw_backend::Condition>,
) -> Result<()> {
    let event = AuditEvent::new(events::LOCK_DELETED)
        .with("target", target)
        .with("actor", actor)
        .for_operation(operation_id, "commit");
    locks
        .delete_audited(target, audit.clone(), AuditIntent::new(event, checks, None))
        .await?;
    Ok(())
}

/// List active locks.
pub async fn list(locks: &Arc<dyn LockStore>) -> Result<Vec<Lock>> {
    locks.list().await
}

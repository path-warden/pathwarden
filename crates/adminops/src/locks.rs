//! Unified lock operations (specs/resources-console; Requirement 9): create/delete/list user locks
//! over a shared [`LockStore`], used by both the CLI (`/auth/v1/locks`) and the web console
//! (`/admin/v1/locks`). Both doors now support a TTL (the web door previously did not — a drift this
//! unification removes).

use pw_audit::{events, AuditEvent, Log};
use pw_errs::{Error, Result};
use pw_locks::{Lock, LockStore};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Create a lock on `target`. `ttl_secs == 0` means no expiry. Audits `LOCK_CREATED`.
pub async fn create(
    locks: &Arc<dyn LockStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    target: &str,
    reason: &str,
    ttl_secs: u64,
) -> Result<()> {
    if target.trim().is_empty() {
        return Err(Error::bad_parameter("lock target is required"));
    }
    let expires_at = if ttl_secs == 0 {
        None
    } else {
        Some(SystemTime::now() + Duration::from_secs(ttl_secs))
    };
    locks
        .create(Lock {
            target: target.to_string(),
            reason: reason.to_string(),
            expires_at,
        })
        .await?;
    let _ = audit
        .emit(
            AuditEvent::new(events::LOCK_CREATED)
                .with("target", target)
                .with("actor", actor),
        )
        .await;
    Ok(())
}

/// Remove a lock. Audits `LOCK_DELETED`.
pub async fn delete(
    locks: &Arc<dyn LockStore>,
    audit: &Arc<dyn Log>,
    actor: &str,
    target: &str,
) -> Result<()> {
    locks.delete(target).await?;
    let _ = audit
        .emit(
            AuditEvent::new(events::LOCK_DELETED)
                .with("target", target)
                .with("actor", actor),
        )
        .await;
    Ok(())
}

/// List active locks.
pub async fn list(locks: &Arc<dyn LockStore>) -> Result<Vec<Lock>> {
    locks.list().await
}

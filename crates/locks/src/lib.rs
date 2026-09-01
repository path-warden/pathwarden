//! Lock store: immediate access revocation for a principal (design.md §3.5; Requirement 5.5-6).
//!
//! [`LockStore::check`] is **fail-closed**: a present lock denies (403), and any backend error
//! other than "not found" surfaces as [`pw_errs::Error::Unavailable`] (503) rather than silently
//! allowing access. Creating a lock only persists it here; the auth service additionally calls
//! `websession::revoke_all` so browser sessions die synchronously (orchestrated at that layer to
//! avoid a crate cycle).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_backend::{Backend, Item, Watcher};
use pw_errs::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

const LOCK_PREFIX: &str = "/locks/";

/// A lock targeting a principal (user or node name).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lock {
    pub target: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: Option<SystemTime>,
}

impl Lock {
    pub fn new(target: impl Into<String>, reason: impl Into<String>) -> Self {
        Lock {
            target: target.into(),
            reason: reason.into(),
            expires_at: None,
        }
    }
    fn is_active(&self, now: SystemTime) -> bool {
        match self.expires_at {
            Some(at) => now < at,
            None => true,
        }
    }
}

/// The lock-store contract.
#[async_trait]
pub trait LockStore: Send + Sync {
    /// `Ok(())` if unlocked; `AccessDenied` if a lock is active; `Unavailable` if the store errors.
    async fn check(&self, principal: &str) -> Result<()>;
    async fn create(&self, lock: Lock) -> Result<()>;
    async fn delete(&self, target: &str) -> Result<()>;
    /// Watch for lock changes affecting `principal` (used to kill live sessions).
    async fn watch(&self, principal: &str) -> Result<Box<dyn Watcher>>;
    /// All currently-active locks (specs/admin-console-completion; Requirement 9). Used by the admin
    /// console to enumerate revocations.
    async fn list(&self) -> Result<Vec<Lock>>;
}

fn lock_key(target: &str) -> String {
    format!("{LOCK_PREFIX}{target}")
}

/// The half-open `[start, end)` range covering every lock key.
fn lock_range() -> (String, String) {
    let mut end = LOCK_PREFIX.as_bytes().to_vec();
    if let Some(last) = end.last_mut() {
        *last = last.saturating_add(1);
    }
    (
        LOCK_PREFIX.to_string(),
        String::from_utf8(end).unwrap_or_else(|_| format!("{LOCK_PREFIX}\u{7f}")),
    )
}

/// A [`LockStore`] backed by the key-value backend.
pub struct BackendLockStore {
    backend: Arc<dyn Backend>,
}

impl BackendLockStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        BackendLockStore { backend }
    }
}

#[async_trait]
impl LockStore for BackendLockStore {
    async fn check(&self, principal: &str) -> Result<()> {
        match self.backend.get(&lock_key(principal)).await {
            Ok(item) => {
                let lock: Lock = serde_json::from_slice(&item.value)
                    .map_err(|e| Error::internal(format!("lock decode: {e}")))?;
                if lock.is_active(SystemTime::now()) {
                    Err(Error::access_denied("locked"))
                } else {
                    Ok(())
                }
            }
            Err(Error::NotFound(_)) => Ok(()),
            // Fail closed: never let a store outage be read as "unlocked".
            Err(e) => Err(Error::unavailable(format!("lock store unavailable: {e}"))),
        }
    }

    async fn create(&self, lock: Lock) -> Result<()> {
        let value =
            serde_json::to_vec(&lock).map_err(|e| Error::internal(format!("lock encode: {e}")))?;
        let mut item = Item::new(lock_key(&lock.target), value);
        item.expires = lock.expires_at;
        self.backend.put(item).await?;
        Ok(())
    }

    async fn delete(&self, target: &str) -> Result<()> {
        match self.backend.delete(&lock_key(target)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn watch(&self, principal: &str) -> Result<Box<dyn Watcher>> {
        self.backend.watch(&lock_key(principal)).await
    }

    async fn list(&self) -> Result<Vec<Lock>> {
        let (start, end) = lock_range();
        let items = self.backend.get_range(&start, &end, 0).await?;
        let now = SystemTime::now();
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let lock: Lock = serde_json::from_slice(&item.value)
                .map_err(|e| Error::internal(format!("lock decode: {e}")))?;
            if lock.is_active(now) {
                out.push(lock);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_backend::{Event, MemoryBackend};
    use pw_test_support::TestResult;
    use std::time::Duration;

    #[tokio::test]
    async fn unlocked_principal_passes() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        assert!(store.check("alice").await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn locked_principal_is_denied() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        store.create(Lock::new("alice", "incident")).await?;
        assert!(matches!(
            store.check("alice").await,
            Err(Error::AccessDenied(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn deleting_lock_restores_access() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        store.create(Lock::new("bob", "x")).await?;
        store.delete("bob").await?;
        assert!(store.check("bob").await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn list_returns_active_locks() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        assert!(store.list().await?.is_empty());
        store.create(Lock::new("alice", "incident")).await?;
        store.create(Lock::new("bob", "review")).await?;
        let locks = store.list().await?;
        assert_eq!(locks.len(), 2);
        let targets: std::collections::BTreeSet<_> =
            locks.iter().map(|l| l.target.as_str()).collect();
        assert!(targets.contains("alice") && targets.contains("bob"));
        // Deleting removes it from the listing.
        store.delete("alice").await?;
        let locks = store.list().await?;
        assert_eq!(locks.len(), 1);
        assert_eq!(locks[0].target, "bob");
        Ok(())
    }

    #[tokio::test]
    async fn expired_lock_is_inactive() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        let lock = Lock {
            target: "carol".into(),
            reason: "temp".into(),
            // Far enough out that the backend sweep won't have removed it yet, but already past.
            expires_at: Some(SystemTime::now() - Duration::from_secs(1)),
        };
        // Put directly (create would set backend TTL and the record might vanish); assert inactive.
        let value = serde_json::to_vec(&lock)?;
        store.backend.put(Item::new("/locks/carol", value)).await?;
        assert!(
            store.check("carol").await.is_ok(),
            "expired lock is inactive"
        );
        Ok(())
    }

    #[tokio::test]
    async fn watch_sees_lock_creation() -> TestResult {
        let store = BackendLockStore::new(MemoryBackend::new());
        let mut w = store.watch("dave").await?;
        store.create(Lock::new("dave", "y")).await?;
        let ev = tokio::time::timeout(Duration::from_secs(2), w.next())
            .await
            .map_err(|error| format!("lock watch timed out: {error}"))?;
        assert!(matches!(ev, Some(Event::Put(_))));
        Ok(())
    }

    // A backend whose `get` always fails, to prove fail-closed behavior.
    struct FailingBackend;

    #[async_trait]
    impl Backend for FailingBackend {
        async fn create(&self, _: Item) -> Result<Item> {
            Err(Error::unavailable("down"))
        }
        async fn put(&self, _: Item) -> Result<Item> {
            Err(Error::unavailable("down"))
        }
        async fn get(&self, _: &str) -> Result<Item> {
            Err(Error::unavailable("down"))
        }
        async fn delete(&self, _: &str) -> Result<()> {
            Err(Error::unavailable("down"))
        }
        async fn delete_range(&self, _: &str, _: &str) -> Result<()> {
            Err(Error::unavailable("down"))
        }
        async fn get_range(&self, _: &str, _: &str, _: usize) -> Result<Vec<Item>> {
            Err(Error::unavailable("down"))
        }
        async fn compare_and_swap(&self, _: Item, _: Item) -> Result<Item> {
            Err(Error::unavailable("down"))
        }
        async fn watch(&self, _: &str) -> Result<Box<dyn Watcher>> {
            Err(Error::unavailable("down"))
        }
        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn store_outage_fails_closed_with_503() -> TestResult {
        let store = BackendLockStore::new(Arc::new(FailingBackend));
        assert!(
            matches!(store.check("anyone").await, Err(Error::Unavailable(_))),
            "store outage must deny, not allow"
        );
        Ok(())
    }
}

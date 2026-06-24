//! App session tracking and live-session lock enforcement (design.md §3.10; Requirement 13.4).
//!
//! Each app session is recorded in the backend at `/sessions/app/<id>` so it is visible
//! cluster-wide and can be terminated. A per-session lock watcher cancels the session's
//! [`CancellationToken`] the moment a lock for the session user appears, so an operator's
//! `pathwardctl lock create` immediately tears down active sessions.

use pw_backend::{Backend, Event, Item};
use pw_errs::{Error, Result};
use pw_locks::LockStore;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;
use tokio_util::sync::CancellationToken;

fn session_key(id: &str) -> String {
    format!("/sessions/app/{id}")
}

/// A tracked application session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppSession {
    pub id: String,
    pub username: String,
    pub app_name: String,
    pub started_at: SystemTime,
}

/// Backend-backed app session registry.
pub struct AppSessionTracker {
    backend: Arc<dyn Backend>,
}

impl AppSessionTracker {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        AppSessionTracker { backend }
    }

    pub async fn start(&self, session: &AppSession) -> Result<()> {
        let value = serde_json::to_vec(session)
            .map_err(|e| Error::internal(format!("session encode: {e}")))?;
        self.backend.put(Item::new(session_key(&session.id), value)).await?;
        Ok(())
    }

    pub async fn end(&self, id: &str) -> Result<()> {
        match self.backend.delete(&session_key(id)).await {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn list(&self) -> Result<Vec<AppSession>> {
        let items = self
            .backend
            .get_range("/sessions/app/", "/sessions/app0", 0)
            .await?;
        Ok(items
            .iter()
            .filter_map(|i| serde_json::from_slice(&i.value).ok())
            .collect())
    }
}

/// Watch the lock store for `principal`; cancel `cancel` as soon as a lock appears (or when the
/// session itself ends / `cancel` is already fired). Run as a background task per session.
pub async fn monitor_lock(
    lock_store: Arc<dyn LockStore>,
    principal: String,
    cancel: CancellationToken,
) {
    // If already locked at session start, terminate immediately.
    if lock_store.check(&principal).await.is_err() {
        cancel.cancel();
        return;
    }
    let mut watcher = match lock_store.watch(&principal).await {
        Ok(w) => w,
        Err(_) => return,
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            event = watcher.next() => match event {
                Some(Event::Put(_)) => {
                    // A lock for this principal was created.
                    cancel.cancel();
                    return;
                }
                Some(_) => continue,
                None => return,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use pw_backend::MemoryBackend;
    use pw_locks::{BackendLockStore, Lock};
    use std::time::Duration;

    #[tokio::test]
    async fn session_tracker_start_list_end() {
        let tracker = AppSessionTracker::new(MemoryBackend::new());
        let s = AppSession {
            id: "s1".into(),
            username: "alice".into(),
            app_name: "web".into(),
            started_at: SystemTime::now(),
        };
        tracker.start(&s).await.unwrap();
        assert_eq!(tracker.list().await.unwrap().len(), 1);
        tracker.end("s1").await.unwrap();
        assert_eq!(tracker.list().await.unwrap().len(), 0);
    }

    #[tokio::test]
    async fn lock_cancels_live_session() {
        let backend = MemoryBackend::new();
        let store: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend));
        let cancel = CancellationToken::new();
        let monitor = tokio::spawn(monitor_lock(store.clone(), "alice".into(), cancel.clone()));

        // Session is running; not cancelled yet.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!cancel.is_cancelled());

        // Operator locks alice -> the session is torn down.
        store.create(Lock::new("alice", "incident")).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), cancel.cancelled())
            .await
            .expect("lock must cancel the session");
        assert!(cancel.is_cancelled());
        let _ = monitor.await;
    }

    #[tokio::test]
    async fn already_locked_user_is_cancelled_immediately() {
        let backend = MemoryBackend::new();
        let store: Arc<dyn LockStore> = Arc::new(BackendLockStore::new(backend));
        store.create(Lock::new("bob", "x")).await.unwrap();
        let cancel = CancellationToken::new();
        monitor_lock(store, "bob".into(), cancel.clone()).await;
        assert!(cancel.is_cancelled());
    }
}

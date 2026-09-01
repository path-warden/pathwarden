//! Shared conformance suite every [`Backend`](crate::Backend) adapter must pass (Requirement 18.3).
//!
//! Adapters in other crates call [`run_conformance`] from their own `#[tokio::test]`. The suite uses
//! `?` for backend operations and `assert!`/`assert_eq!` for value checks; it never uses
//! `.unwrap()`/`.expect()`, so it satisfies the workspace no-panic gate.

use crate::{Backend, Event, Item};
use pw_errs::{Error, Result};
use std::time::{Duration, SystemTime};

const P: &str = "/conf/";

/// Run the full conformance suite against an empty backend.
pub async fn run_conformance(b: &dyn Backend) -> Result<()> {
    crud_roundtrip(b).await?;
    create_is_atomic(b).await?;
    missing_keys_report_not_found(b).await?;
    range_queries(b).await?;
    delete_range_works(b).await?;
    compare_and_swap_semantics(b).await?;
    watch_delivers_ordered_events(b).await?;
    ttl_expiry(b).await?;
    Ok(())
}

async fn crud_roundtrip(b: &dyn Backend) -> Result<()> {
    let key = format!("{P}crud/a");
    let created = b.create(Item::new(&key, b"v1".to_vec())).await?;
    assert!(
        !created.revision.is_empty(),
        "create must assign a revision"
    );

    let fetched = b.get(&key).await?;
    assert_eq!(fetched.value, b"v1");
    assert_eq!(fetched.revision, created.revision);

    let updated = b.put(Item::new(&key, b"v2".to_vec())).await?;
    assert_ne!(
        updated.revision, created.revision,
        "put must assign a new revision"
    );
    assert_eq!(b.get(&key).await?.value, b"v2");

    b.delete(&key).await?;
    assert!(matches!(b.get(&key).await, Err(Error::NotFound(_))));
    Ok(())
}

async fn create_is_atomic(b: &dyn Backend) -> Result<()> {
    let key = format!("{P}atomic/once");
    b.create(Item::new(&key, b"first".to_vec())).await?;
    let second = b.create(Item::new(&key, b"second".to_vec())).await;
    assert!(
        matches!(second, Err(Error::AlreadyExists(_))),
        "second create on an existing key must conflict"
    );
    assert_eq!(
        b.get(&key).await?.value,
        b"first",
        "value must be unchanged"
    );
    Ok(())
}

async fn missing_keys_report_not_found(b: &dyn Backend) -> Result<()> {
    assert!(matches!(
        b.get(&format!("{P}missing/x")).await,
        Err(Error::NotFound(_))
    ));
    assert!(matches!(
        b.delete(&format!("{P}missing/x")).await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

async fn range_queries(b: &dyn Backend) -> Result<()> {
    for k in ["a", "b", "c", "d"] {
        b.put(Item::new(format!("{P}range/{k}"), k.as_bytes().to_vec()))
            .await?;
    }
    let start = format!("{P}range/");
    let end = format!("{P}range0"); // '0' > '/' so this bounds the whole prefix
    let all = b.get_range(&start, &end, 0).await?;
    assert_eq!(all.len(), 4, "unbounded range returns every key");
    // Sorted ascending by key.
    assert_eq!(all[0].key, format!("{P}range/a"));
    assert_eq!(all[3].key, format!("{P}range/d"));

    let limited = b.get_range(&start, &end, 2).await?;
    assert_eq!(limited.len(), 2, "limit caps the result count");
    Ok(())
}

async fn delete_range_works(b: &dyn Backend) -> Result<()> {
    for k in ["x", "y", "z"] {
        b.put(Item::new(format!("{P}drange/{k}"), k.as_bytes().to_vec()))
            .await?;
    }
    let start = format!("{P}drange/");
    let end = format!("{P}drange0");
    b.delete_range(&start, &end).await?;
    assert_eq!(b.get_range(&start, &end, 0).await?.len(), 0);
    Ok(())
}

async fn compare_and_swap_semantics(b: &dyn Backend) -> Result<()> {
    let key = format!("{P}cas/k");
    let v1 = b.create(Item::new(&key, b"1".to_vec())).await?;

    // Stale expected revision must fail.
    let stale = Item {
        key: key.clone(),
        value: Vec::new(),
        revision: "does-not-match".to_string(),
        expires: None,
    };
    let bad = b
        .compare_and_swap(stale, Item::new(&key, b"X".to_vec()))
        .await;
    assert!(matches!(bad, Err(Error::AlreadyExists(_))));
    assert_eq!(b.get(&key).await?.value, b"1", "failed CAS must not mutate");

    // Correct expected revision succeeds and bumps the revision.
    let swapped = b
        .compare_and_swap(v1.clone(), Item::new(&key, b"2".to_vec()))
        .await?;
    assert_eq!(swapped.value, b"2");
    assert_ne!(swapped.revision, v1.revision);
    Ok(())
}

async fn watch_delivers_ordered_events(b: &dyn Backend) -> Result<()> {
    let prefix = format!("{P}watch/");
    let mut w = b.watch(&prefix).await?;

    b.put(Item::new(format!("{prefix}a"), b"1".to_vec()))
        .await?;
    b.put(Item::new(format!("{prefix}b"), b"2".to_vec()))
        .await?;
    b.delete(&format!("{prefix}a")).await?;

    match next_event(&mut *w).await? {
        Event::Put(item) => assert_eq!(item.key, format!("{prefix}a")),
        other => return Err(Error::internal(format!("expected Put(a), got {other:?}"))),
    }
    match next_event(&mut *w).await? {
        Event::Put(item) => assert_eq!(item.key, format!("{prefix}b")),
        other => return Err(Error::internal(format!("expected Put(b), got {other:?}"))),
    }
    match next_event(&mut *w).await? {
        Event::Delete { key } => assert_eq!(key, format!("{prefix}a")),
        other => {
            return Err(Error::internal(format!(
                "expected Delete(a), got {other:?}"
            )))
        }
    }
    Ok(())
}

async fn ttl_expiry(b: &dyn Backend) -> Result<()> {
    // An already-past expiry is invisible immediately (lazy expiry on read).
    let past = format!("{P}ttl/past");
    let yesterday = SystemTime::now() - Duration::from_secs(60);
    b.put(Item::new(&past, b"old".to_vec()).with_expiry(yesterday))
        .await?;
    assert!(matches!(b.get(&past).await, Err(Error::NotFound(_))));

    // A near-future expiry disappears after the sweep interval elapses.
    let soon = format!("{P}ttl/soon");
    let at = SystemTime::now() + Duration::from_millis(50);
    b.put(Item::new(&soon, b"v".to_vec()).with_expiry(at))
        .await?;
    assert!(b.get(&soon).await.is_ok(), "not yet expired");
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(matches!(b.get(&soon).await, Err(Error::NotFound(_))));
    Ok(())
}

async fn next_event(w: &mut dyn crate::Watcher) -> Result<Event> {
    match tokio::time::timeout(Duration::from_secs(2), w.next()).await {
        Ok(Some(ev)) => Ok(ev),
        Ok(None) => Err(Error::internal("watcher closed unexpectedly")),
        Err(_) => Err(Error::internal("timed out waiting for watch event")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryBackend;

    #[tokio::test]
    async fn memory_backend_passes_conformance() -> Result<()> {
        let b = MemoryBackend::new();
        run_conformance(b.as_ref()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn memory_watcher_delivers_ordered_events() -> Result<()> {
        let b = MemoryBackend::new();
        watch_delivers_ordered_events(b.as_ref()).await
    }

    #[tokio::test]
    async fn memory_atomic_create_rejects_duplicate() -> Result<()> {
        let b = MemoryBackend::new();
        create_is_atomic(b.as_ref()).await
    }
}

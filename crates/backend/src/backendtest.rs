//! Shared conformance suite every [`Backend`](crate::Backend) adapter must pass (Requirement 18.3).
//!
//! Adapters in other crates call [`run_conformance`] from their own `#[tokio::test]`. The suite uses
//! `?` for backend operations and `assert!`/`assert_eq!` for value checks; it never uses
//! `.unwrap()`/`.expect()`, so it satisfies the workspace no-panic gate.

use crate::{
    Backend, Batch, Change, Condition, Event, Item, Mutation, MutationKind, PositionedWatch,
    Snapshot, WatchEvent,
};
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
    positioned_snapshot_is_complete_and_live(b).await?;
    positioned_snapshot_races_atomic_commit(b).await?;
    excluded_activity_advances_watermark(b).await?;
    foreign_cursor_requires_reset(b).await?;
    ttl_expiry(b).await?;
    conditional_batch_semantics(b).await?;
    batch_edge_cases(b).await?;
    watermark_freshness_and_predicates(b).await?;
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
    let prefix = format!("{P}watch/{}/", uuid::Uuid::new_v4());
    let mut positioned = b.subscribe_after(&prefix, None).await?;
    let snapshot = take_snapshot(&mut positioned)?;
    assert!(snapshot.items.is_empty());

    let a = b
        .put(Item::new(format!("{prefix}a"), b"1".to_vec()))
        .await?;
    let second = b
        .put(Item::new(format!("{prefix}b"), b"2".to_vec()))
        .await?;
    b.delete(&a.key).await?;
    let expected = [
        Event::Put(a.clone()),
        Event::Put(second),
        Event::Delete { key: a.key.clone() },
    ];
    let delivered = distinct_changes(&mut *positioned.events, expected.len()).await?;
    for (change, event) in delivered.iter().zip(&expected) {
        assert_eq!(&change.event, event);
        assert!(!change.operation_id.is_empty());
        assert!(!change.commit_revision.is_empty());
        assert_ne!(change.cursor, snapshot.cursor);
        if let Event::Put(item) = &change.event {
            assert_eq!(change.commit_revision, item.revision);
        }
    }
    assert_eq!(delivered[0].previous_revision, None);
    assert_eq!(delivered[1].previous_revision, None);
    assert_eq!(
        delivered[2].previous_revision.as_deref(),
        Some(a.revision.as_str())
    );

    // The row for `a` no longer exists. Replay must retain the original Put and exact identity,
    // not reconstruct history by reading current KV or allocate new cursors on redelivery.
    let mut replay = b.subscribe_after(&prefix, Some(snapshot.cursor)).await?;
    assert!(replay.snapshot.is_none());
    assert_eq!(
        distinct_changes(&mut *replay.events, expected.len()).await?,
        delivered
    );
    let mut suffix = b
        .subscribe_after(&prefix, Some(delivered[0].cursor))
        .await?;
    assert!(suffix.snapshot.is_none());
    assert_eq!(
        distinct_changes(&mut *suffix.events, 2).await?,
        delivered[1..]
    );
    Ok(())
}

async fn positioned_snapshot_is_complete_and_live(b: &dyn Backend) -> Result<()> {
    let prefix = format!("{P}snapshot-live/{}/", uuid::Uuid::new_v4());
    let z = b
        .put(Item::new(format!("{prefix}z"), b"z".to_vec()))
        .await?;
    let a = b
        .put(Item::new(format!("{prefix}a"), b"a".to_vec()))
        .await?;
    b.put(
        Item::new(format!("{prefix}expired"), b"old".to_vec()).with_expiry(SystemTime::UNIX_EPOCH),
    )
    .await?;
    let mut positioned = b.subscribe_after(&prefix, None).await?;
    let snapshot = take_snapshot(&mut positioned)?;
    assert_eq!(snapshot.items, vec![a, z]);
    assert!(!snapshot.revision.is_empty());
    Ok(())
}

async fn positioned_snapshot_races_atomic_commit(b: &dyn Backend) -> Result<()> {
    // Exercise both polling orders, including the synchronous in-memory adapter. A database
    // adapter can acquire its transaction in either order; both complete states are acceptable.
    for subscribe_first in [true, false] {
        let prefix = format!("{P}snapshot-race/{}/", uuid::Uuid::new_v4());
        let a = b
            .put(Item::new(format!("{prefix}a"), b"old".to_vec()))
            .await?;
        let gone = b
            .put(Item::new(format!("{prefix}b"), b"delete".to_vec()))
            .await?;
        let renewed = b
            .put(
                Item::new(format!("{prefix}c"), b"ttl".to_vec())
                    .with_expiry(SystemTime::now() + Duration::from_secs(3600)),
            )
            .await?;
        let batch = Batch {
            operation_id: format!("{prefix}commit"),
            checks: vec![Condition::Revision {
                key: renewed.key.clone(),
                revision: renewed.revision.clone(),
            }],
            writes: vec![
                Mutation::Put(Item::new(&a.key, b"new".to_vec())),
                Mutation::Delete {
                    key: gone.key.clone(),
                    expected_revision: Some(gone.revision.clone()),
                },
                Mutation::Put(Item::new(&renewed.key, b"refreshed".to_vec())),
                Mutation::Put(Item::new(format!("{prefix}d"), b"created".to_vec())),
            ],
        };
        let (positioned, committed) = if subscribe_first {
            tokio::join!(b.subscribe_after(&prefix, None), b.conditional_batch(batch))
        } else {
            let (committed, positioned) =
                tokio::join!(b.conditional_batch(batch), b.subscribe_after(&prefix, None));
            (positioned, committed)
        };
        let mut positioned = positioned?;
        let committed = committed?;
        let snapshot = take_snapshot(&mut positioned)?;
        let before = vec![a, gone, renewed];
        let after = vec![
            b.get(&format!("{prefix}a")).await?,
            b.get(&format!("{prefix}c")).await?,
            b.get(&format!("{prefix}d")).await?,
        ];
        let captured_before = snapshot.items == before;
        assert!(
            captured_before || snapshot.items == after,
            "snapshot must not split an atomic commit"
        );
        let mut state: std::collections::BTreeMap<String, Item> = snapshot
            .items
            .into_iter()
            .map(|item| (item.key.clone(), item))
            .collect();
        let marker = b
            .put(Item::new(format!("{prefix}z-marker"), b"barrier".to_vec()))
            .await?;
        let mut seen: Vec<Change> = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let change = next_change(&mut *positioned.events).await?;
                if change.event == Event::Put(marker.clone()) {
                    break;
                }
                if let Some(prior) = seen.iter().find(|prior| prior.cursor == change.cursor) {
                    assert_eq!(
                        prior, &change,
                        "duplicate cursors must preserve exact committed identity"
                    );
                    continue;
                }
                assert_eq!(change.operation_id, committed.operation_id);
                assert_eq!(change.commit_revision, committed.commit_revision);
                match &change.event {
                    Event::Put(item) => {
                        state.insert(item.key.clone(), item.clone());
                    }
                    Event::Delete { key } => {
                        state.remove(key);
                    }
                }
                seen.push(change);
            }
            Ok::<(), Error>(())
        })
        .await
        .map_err(|error| Error::internal(format!("snapshot race timed out: {error}")))??;
        assert_eq!(
            seen.len(),
            if captured_before {
                committed.mutations.len()
            } else {
                0
            }
        );
        assert_eq!(
            state.into_values().collect::<Vec<_>>(),
            after,
            "snapshot plus tail must omit no transition"
        );
    }
    Ok(())
}

async fn excluded_activity_advances_watermark(b: &dyn Backend) -> Result<()> {
    let base = format!("{P}watermark/{}/", uuid::Uuid::new_v4());
    let prefix = format!("{base}wanted/");
    let mut positioned = b.subscribe_after(&prefix, None).await?;
    let initial = take_snapshot(&mut positioned)?.cursor;
    b.put(Item::new(
        format!("{base}excluded/key"),
        b"excluded".to_vec(),
    ))
    .await?;
    let progress =
        match tokio::time::timeout(Duration::from_secs(2), positioned.events.next()).await {
            Ok(Some(WatchEvent::Watermark(cursor))) => cursor,
            other => {
                return Err(Error::internal(format!(
                    "excluded activity did not produce a watermark: {other:?}"
                )))
            }
        };
    assert_ne!(progress, initial);
    let mut replay = b.subscribe_after(&prefix, Some(progress)).await?;
    assert!(replay.snapshot.is_none());
    let wanted = b
        .put(Item::new(format!("{prefix}key"), b"included".to_vec()))
        .await?;
    assert_eq!(
        next_change(&mut *replay.events).await?.event,
        Event::Put(wanted)
    );
    Ok(())
}

async fn foreign_cursor_requires_reset(b: &dyn Backend) -> Result<()> {
    let foreign = crate::MemoryBackend::new();
    let mut foreign_watch = foreign.subscribe_after(P, None).await?;
    let foreign_cursor = take_snapshot(&mut foreign_watch)?.cursor;
    foreign.close().await?;
    assert!(matches!(
        b.subscribe_after(P, Some(foreign_cursor)).await,
        Err(Error::HistoryUnavailable(_))
    ));
    let mut reset = b.subscribe_after(P, None).await?;
    assert_ne!(take_snapshot(&mut reset)?.cursor, foreign_cursor);
    Ok(())
}

async fn ttl_expiry(b: &dyn Backend) -> Result<()> {
    // An already-past expiry is invisible immediately (lazy expiry on read).
    let past = format!("{P}ttl/past");
    let yesterday = SystemTime::now() - Duration::from_secs(60);
    b.put(Item::new(&past, b"old".to_vec()).with_expiry(yesterday))
        .await?;
    assert!(matches!(b.get(&past).await, Err(Error::NotFound(_))));

    // Allow the live database round-trip to complete before the absolute expiry; a 50 ms
    // lifetime incorrectly made ordinary query latency part of the storage contract.
    let soon = format!("{P}ttl/soon");
    let at = SystemTime::now() + Duration::from_secs(1);
    b.put(Item::new(&soon, b"v".to_vec()).with_expiry(at))
        .await?;
    assert!(b.get(&soon).await.is_ok(), "not yet expired");
    tokio::time::sleep(
        at.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_millis(20),
    )
    .await;
    assert!(matches!(b.get(&soon).await, Err(Error::NotFound(_))));
    Ok(())
}
async fn conditional_batch_semantics(b: &dyn Backend) -> Result<()> {
    let key_a = format!("{P}batch/a");
    let key_b = format!("{P}batch/b");
    let batch = Batch {
        operation_id: format!(
            "{P}operation/{}",
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ),
        checks: vec![Condition::Absent { key: key_a.clone() }],
        writes: vec![
            Mutation::Put(Item::new(&key_a, b"a".to_vec())),
            Mutation::Put(Item::new(&key_b, b"b".to_vec())),
        ],
    };
    let receipt = b.conditional_batch(batch.clone()).await?;
    assert_eq!(receipt.operation_id, batch.operation_id);
    assert_eq!(b.get(&key_a).await?.value, b"a");
    assert_eq!(b.get(&key_b).await?.value, b"b");
    assert_eq!(b.conditional_batch(batch).await?, receipt);
    let conflict = Batch {
        operation_id: receipt.operation_id.clone(),
        checks: Vec::new(),
        writes: Vec::new(),
    };
    assert!(matches!(
        b.conditional_batch(conflict).await,
        Err(Error::AlreadyExists(_))
    ));
    let failed = Batch {
        operation_id: format!("{}/fail", receipt.operation_id),
        checks: vec![Condition::Absent { key: key_a }],
        writes: vec![Mutation::Put(Item::new(
            format!("{P}batch/c"),
            b"c".to_vec(),
        ))],
    };
    assert!(b.conditional_batch(failed).await.is_err());
    assert!(matches!(
        b.get(&format!("{P}batch/c")).await,
        Err(Error::NotFound(_))
    ));
    Ok(())
}

async fn batch_edge_cases(b: &dyn Backend) -> Result<()> {
    let base = format!(
        "{P}edge/{}/",
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|error| Error::internal(format!("test clock: {error}")))?
            .as_nanos()
    );

    let renewed = b
        .put(Item::new(format!("{base}renew"), b"old".to_vec()))
        .await?;
    let current = b
        .put(Item::new(renewed.key.clone(), b"new".to_vec()))
        .await?;
    let mut watcher = b.subscribe_after(&renewed.key, None).await?;
    assert_eq!(take_snapshot(&mut watcher)?.items, vec![current.clone()]);
    let stale = b
        .conditional_batch(Batch {
            operation_id: format!("{base}stale"),
            checks: vec![],
            writes: vec![Mutation::Delete {
                key: renewed.key.clone(),
                expected_revision: Some(renewed.revision),
            }],
        })
        .await;
    assert!(matches!(stale, Err(Error::AlreadyExists(_))));
    // A committed marker supplies an ordering barrier: the rejected delete cannot appear before
    // it, and the positioned stream cannot redeliver changes covered by its initial snapshot.
    let marker = b
        .put(Item::new(
            format!("{}/marker", renewed.key),
            b"barrier".to_vec(),
        ))
        .await?;
    assert_eq!(
        next_change(&mut *watcher.events).await?.event,
        Event::Put(marker)
    );
    assert_eq!(b.get(&renewed.key).await?.revision, current.revision);

    let kind_key = format!("{base}kinds");
    let created = b
        .conditional_batch(Batch {
            operation_id: format!("{base}created"),
            checks: vec![],
            writes: vec![Mutation::Put(Item::new(kind_key.clone(), b"1".to_vec()))],
        })
        .await?;
    assert!(matches!(created.mutations[0].kind, MutationKind::Created));
    let replaced = b
        .conditional_batch(Batch {
            operation_id: format!("{base}replaced"),
            checks: vec![],
            writes: vec![Mutation::Put(Item::new(kind_key.clone(), b"2".to_vec()))],
        })
        .await?;
    assert!(matches!(replaced.mutations[0].kind, MutationKind::Replaced));
    assert_eq!(
        b.get(&kind_key).await?.revision,
        replaced.mutations[0].revision
    );
    let deleted = b
        .conditional_batch(Batch {
            operation_id: format!("{base}deleted"),
            checks: Vec::new(),
            writes: vec![Mutation::Delete {
                key: kind_key.clone(),
                expected_revision: Some(replaced.mutations[0].revision.clone()),
            }],
        })
        .await?;
    assert_eq!(deleted.mutations[0].kind, MutationKind::Deleted);
    assert!(matches!(b.get(&kind_key).await, Err(Error::NotFound(_))));
    let rollback = Batch {
        operation_id: format!("{base}rollback"),
        checks: vec![],
        writes: vec![
            Mutation::Put(Item::new(format!("{base}partial"), b"no".to_vec())),
            Mutation::Delete {
                key: format!("{base}missing"),
                expected_revision: Some("stale".into()),
            },
        ],
    };
    assert!(b.conditional_batch(rollback).await.is_err());
    assert!(matches!(
        b.get(&format!("{base}partial")).await,
        Err(Error::NotFound(_))
    ));

    let race_key = format!("{base}race");
    let race = Batch {
        operation_id: format!("{base}same-op"),
        checks: vec![Condition::Absent {
            key: race_key.clone(),
        }],
        writes: vec![Mutation::Put(Item::new(
            race_key.clone(),
            b"winner".to_vec(),
        ))],
    };
    let (left, right) = tokio::join!(b.conditional_batch(race.clone()), b.conditional_batch(race));
    let left = left?;
    let right = right?;
    assert_eq!(left, right);
    let claim = format!("{base}claim");
    let one = Batch {
        operation_id: format!("{base}one"),
        checks: vec![Condition::Absent { key: claim.clone() }],
        writes: vec![
            Mutation::Put(Item::new(format!("{base}one-value"), b"1".to_vec())),
            Mutation::Put(Item::new(claim.clone(), b"1".to_vec())),
        ],
    };
    let two = Batch {
        operation_id: format!("{base}two"),
        checks: vec![Condition::Absent { key: claim.clone() }],
        writes: vec![
            Mutation::Put(Item::new(format!("{base}two-value"), b"2".to_vec())),
            Mutation::Put(Item::new(claim, b"2".to_vec())),
        ],
    };
    let (one, two) = tokio::join!(b.conditional_batch(one), b.conditional_batch(two));
    assert!(one.is_ok() ^ two.is_ok());
    let loser_key = if one.is_ok() {
        format!("{base}two-value")
    } else {
        format!("{base}one-value")
    };
    assert!(
        matches!(b.get(&loser_key).await, Err(Error::NotFound(_))),
        "losing batch cannot leave a partial write"
    );
    Ok(())
}

fn take_snapshot(positioned: &mut PositionedWatch) -> Result<Snapshot> {
    positioned
        .snapshot
        .take()
        .ok_or_else(|| Error::internal("reset subscription omitted its snapshot"))
}

async fn next_change(w: &mut dyn crate::Watcher) -> Result<Change> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match w.next().await {
                Some(WatchEvent::Change(change)) => return Ok(change),
                Some(WatchEvent::Watermark(_)) => {}
                Some(WatchEvent::ContinuityLost { reason, .. }) => {
                    return Err(Error::internal(format!(
                        "unexpected watch continuity loss: {reason:?}"
                    )))
                }
                None => return Err(Error::internal("watcher closed unexpectedly")),
            }
        }
    })
    .await
    .map_err(|error| Error::internal(format!("timed out waiting for committed change: {error}")))?
}

async fn distinct_changes(w: &mut dyn crate::Watcher, count: usize) -> Result<Vec<Change>> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut changes: Vec<Change> = Vec::with_capacity(count);
        while changes.len() < count {
            let change = next_change(w).await?;
            if let Some(prior) = changes.iter().find(|prior| prior.cursor == change.cursor) {
                assert_eq!(
                    prior, &change,
                    "duplicate cursor changed its committed payload"
                );
            } else {
                changes.push(change);
            }
        }
        Ok(changes)
    })
    .await
    .map_err(|error| Error::internal(format!("ordered changes timed out: {error}")))?
}

async fn watermark_freshness_and_predicates(b: &dyn Backend) -> Result<()> {
    let observed = b.watermark(&[]).await?;
    let created = b
        .put(Item::new(format!("{P}watermark"), b"value".to_vec()))
        .await?;
    let current = b
        .watermark(&[Condition::Revision {
            key: created.key.clone(),
            revision: created.revision.clone(),
        }])
        .await?;
    assert!(current.cursor.has_reached(observed.cursor));
    assert!(current.cursor.same_generation(observed.cursor));
    assert_eq!(current.revision, created.revision);
    assert!(current.observed_at <= tokio::time::Instant::now());
    assert!(matches!(
        b.watermark(&[Condition::Revision {
            key: created.key.clone(),
            revision: "stale".to_owned(),
        }])
        .await,
        Err(Error::AlreadyExists(_))
    ));
    b.close().await?;
    assert!(matches!(b.watermark(&[]).await, Err(Error::Unavailable(_))));
    Ok(())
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

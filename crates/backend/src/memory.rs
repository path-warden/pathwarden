//! In-memory backend with an append-only, bounded, recoverable change log.

use crate::{
    Backend, Batch, BatchReceipt, Change, ChangeCursor, Condition, ContinuityLoss, Event, Item,
    Mutation, MutationKind, MutationReceipt, PositionedWatch, Snapshot, WatchEvent, Watcher,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::{Error, Result};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const SWEEP_INTERVAL: Duration = Duration::from_millis(200);

fn batch_key(check: &Condition) -> &str {
    match check {
        Condition::Absent { key }
        | Condition::Present { key }
        | Condition::Revision { key, .. } => key,
    }
}

#[derive(Debug)]
struct LogEntry {
    change: Change,
    bytes: usize,
}

/// Bounded in-process history shared by adapters. It is intentionally #[doc(hidden)]:
/// consumers use opaque cursors and never inspect its generation or sequence.
#[doc(hidden)]
pub struct LocalChangeLog {
    generation: uuid::Uuid,
    next: u64,
    floor: u64,
    bytes: usize,
    entries: std::collections::VecDeque<LogEntry>,
}

impl LocalChangeLog {
    pub fn new(generation: uuid::Uuid) -> Self {
        Self {
            generation,
            next: 0,
            floor: 0,
            bytes: 0,
            entries: std::collections::VecDeque::new(),
        }
    }
    pub fn cursor(&self) -> ChangeCursor {
        ChangeCursor::from_backend_parts(self.generation, self.next)
    }
    pub fn validate_cursor(&self, cursor: ChangeCursor) -> Result<()> {
        let (generation, sequence) = cursor.backend_parts();
        if generation != self.generation {
            return Err(Error::history_unavailable(
                "change cursor generation mismatch",
            ));
        }
        if sequence < self.floor || sequence > self.next {
            return Err(Error::history_unavailable(
                "change cursor outside retained history",
            ));
        }
        Ok(())
    }
    fn prepare_entry(
        &self,
        index: usize,
        operation_id: &str,
        commit_revision: &str,
        event: Event,
        previous_revision: Option<String>,
    ) -> Result<LogEntry> {
        let offset = u64::try_from(index)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| Error::unavailable("change sequence exhausted"))?;
        let sequence = self
            .next
            .checked_add(offset)
            .ok_or_else(|| Error::unavailable("change sequence exhausted"))?;
        let change = Change {
            cursor: ChangeCursor::from_backend_parts(self.generation, sequence),
            operation_id: operation_id.to_owned(),
            commit_revision: commit_revision.to_owned(),
            event,
            previous_revision,
        };
        let bytes = change.encoded_len()?;
        if bytes > crate::MAX_REPLAY_BYTES {
            return Err(Error::bad_parameter("change exceeds 1 MiB"));
        }
        Ok(LogEntry { change, bytes })
    }
    fn commit_entry(&mut self, entry: LogEntry) {
        self.next = entry.change.cursor.backend_parts().1;
        self.bytes += entry.bytes;
        self.entries.push_back(entry);
        while self.entries.len() > crate::MEMORY_LOG_MAX_EVENTS
            || self.bytes > crate::MEMORY_LOG_MAX_BYTES
        {
            if let Some(entry) = self.entries.pop_front() {
                self.bytes -= entry.bytes;
                self.floor = entry.change.cursor.backend_parts().1;
            }
        }
    }
    pub fn append_batch(
        &mut self,
        operation_id: &str,
        commit_revision: &str,
        events: Vec<(Event, Option<String>)>,
    ) -> Result<()> {
        if events.len() > crate::MAX_REPLAY_EVENTS {
            return Err(Error::bad_parameter("change batch exceeds 1024 events"));
        }
        let mut staged = Vec::with_capacity(events.len());
        let mut bytes = 0usize;
        for (index, (event, previous_revision)) in events.into_iter().enumerate() {
            let entry = self.prepare_entry(
                index,
                operation_id,
                commit_revision,
                event,
                previous_revision,
            )?;
            bytes = bytes
                .checked_add(entry.bytes)
                .ok_or_else(|| Error::bad_parameter("change batch size overflow"))?;
            if bytes > crate::MAX_REPLAY_BYTES {
                return Err(Error::bad_parameter("change batch exceeds 1 MiB"));
            }
            staged.push(entry);
        }
        for entry in staged {
            self.commit_entry(entry);
        }
        Ok(())
    }
    pub fn append_bounded(
        &mut self,
        operation_id: &str,
        commit_revision: &str,
        events: Vec<(Event, Option<String>)>,
    ) -> Result<()> {
        // Preflight the complete logical commit under the state/log lock, then publish one
        // bounded record at a time instead of retaining an unbounded vector of chunks.
        for (index, (event, previous_revision)) in events.iter().enumerate() {
            self.prepare_entry(
                index,
                operation_id,
                commit_revision,
                event.clone(),
                previous_revision.clone(),
            )?;
        }
        for (event, previous_revision) in events {
            let entry =
                self.prepare_entry(0, operation_id, commit_revision, event, previous_revision)?;
            self.commit_entry(entry);
        }
        Ok(())
    }
    fn append_deletions<'a, I>(
        &mut self,
        operation_id: &str,
        commit_revision: &str,
        items: I,
    ) -> Result<()>
    where
        I: Iterator<Item = &'a Item> + Clone,
    {
        // Borrow the locked map; large ranges never allocate a complete key/event vector.
        for (index, item) in items.clone().enumerate() {
            self.prepare_entry(
                index,
                operation_id,
                commit_revision,
                Event::Delete {
                    key: item.key.clone(),
                },
                Some(item.revision.clone()),
            )?;
        }
        for item in items {
            let entry = self.prepare_entry(
                0,
                operation_id,
                commit_revision,
                Event::Delete {
                    key: item.key.clone(),
                },
                Some(item.revision.clone()),
            )?;
            self.commit_entry(entry);
        }
        Ok(())
    }
    pub fn read_after(&self, prefix: &str, cursor: ChangeCursor) -> Result<Vec<WatchEvent>> {
        self.validate_cursor(cursor)?;
        let (_, after) = cursor.backend_parts();
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for entry in self
            .entries
            .iter()
            .filter(|entry| entry.change.cursor.backend_parts().1 > after)
        {
            if out.len() == crate::MAX_REPLAY_EVENTS {
                break;
            }
            let matching = entry.change.event.key().starts_with(prefix);
            // Reserve encoded overhead for the watermark's UUID/u64 cursor as well.
            let size = if matching { entry.bytes } else { 128 };
            if bytes
                .checked_add(size)
                .is_none_or(|total| total > crate::MAX_REPLAY_BYTES)
            {
                break;
            }
            bytes += size;
            out.push(if matching {
                WatchEvent::Change(entry.change.clone())
            } else {
                WatchEvent::Watermark(entry.change.cursor)
            });
        }
        Ok(out)
    }
}

struct Inner {
    map: BTreeMap<String, Item>,
    next_rev: u64,
    generation: uuid::Uuid,
    operations: BTreeMap<String, (String, BatchReceipt)>,
    log: LocalChangeLog,
    closed: bool,
}
impl Inner {
    fn assign_revision(&mut self) -> Result<String> {
        self.next_rev = self
            .next_rev
            .checked_add(1)
            .ok_or_else(|| Error::unavailable("backend revision exhausted"))?;
        Ok(format!("{}:{}", self.generation, self.next_rev))
    }
}

pub struct MemoryBackend {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    sweep: Mutex<Option<JoinHandle<()>>>,
}

impl MemoryBackend {
    pub fn new() -> Arc<Self> {
        let generation = uuid::Uuid::new_v4();
        let inner = Arc::new(Mutex::new(Inner {
            map: BTreeMap::new(),
            next_rev: 0,
            generation,
            operations: BTreeMap::new(),
            log: LocalChangeLog::new(generation),
            closed: false,
        }));
        let notify = Arc::new(Notify::new());
        let backend = Arc::new(Self {
            inner: inner.clone(),
            notify: notify.clone(),
            sweep: Mutex::new(None),
        });
        *backend.sweep.lock() = Some(tokio::spawn(sweep_loop(Arc::downgrade(&backend))));
        backend
    }
    fn append(
        &self,
        inner: &mut Inner,
        operation_id: &str,
        revision: &str,
        events: Vec<(Event, Option<String>)>,
    ) -> Result<()> {
        inner.log.append_batch(operation_id, revision, events)?;
        self.notify.notify_waiters();
        Ok(())
    }
    fn operation_id() -> String {
        uuid::Uuid::new_v4().to_string()
    }
}

async fn sweep_loop(backend: std::sync::Weak<MemoryBackend>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        let Some(backend) = backend.upgrade() else {
            break;
        };
        let now = SystemTime::now();
        let mut guard = backend.inner.lock();
        if guard.closed {
            break;
        }
        if !guard.map.values().any(|item| item.is_expired(now)) {
            continue;
        }
        let before = guard.next_rev;
        let Ok(revision) = guard.assign_revision() else {
            guard.closed = true;
            backend.notify.notify_waiters();
            break;
        };
        let operation_id = MemoryBackend::operation_id();
        let Inner { map, log, .. } = &mut *guard;
        if log
            .append_deletions(
                &operation_id,
                &revision,
                map.values().filter(|item| item.is_expired(now)),
            )
            .is_err()
        {
            guard.next_rev = before;
            guard.closed = true;
            backend.notify.notify_waiters();
            break;
        }
        guard.map.retain(|_, item| !item.is_expired(now));
        backend.notify.notify_waiters();
    }
}

impl Drop for MemoryBackend {
    fn drop(&mut self) {
        if let Some(handle) = self.sweep.get_mut().take() {
            handle.abort();
        }
        self.inner.lock().closed = true;
        self.notify.notify_waiters();
    }
}

#[async_trait]
impl Backend for MemoryBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let now = SystemTime::now();
        if guard
            .map
            .get(&item.key)
            .is_some_and(|old| !old.is_expired(now))
        {
            return Err(Error::already_exists("key exists"));
        }
        let old = guard.map.get(&item.key).map(|i| i.revision.clone());
        let before = guard.next_rev;
        let rev = guard.assign_revision()?;
        item.revision = rev.clone();
        let op = Self::operation_id();
        if let Err(error) =
            self.append(&mut guard, &op, &rev, vec![(Event::Put(item.clone()), old)])
        {
            guard.next_rev = before;
            return Err(error);
        }
        guard.map.insert(item.key.clone(), item.clone());
        Ok(item)
    }
    async fn put(&self, mut item: Item) -> Result<Item> {
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let old = guard.map.get(&item.key).map(|i| i.revision.clone());
        let before = guard.next_rev;
        let rev = guard.assign_revision()?;
        item.revision = rev.clone();
        let op = Self::operation_id();
        if let Err(error) =
            self.append(&mut guard, &op, &rev, vec![(Event::Put(item.clone()), old)])
        {
            guard.next_rev = before;
            return Err(error);
        }
        guard.map.insert(item.key.clone(), item.clone());
        Ok(item)
    }
    async fn get(&self, key: &str) -> Result<Item> {
        let guard = self.inner.lock();
        match guard.map.get(key) {
            Some(item) if !item.is_expired(SystemTime::now()) => Ok(item.clone()),
            _ => Err(Error::not_found("key not found")),
        }
    }
    async fn delete(&self, key: &str) -> Result<()> {
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let old = guard
            .map
            .get(key)
            .cloned()
            .ok_or_else(|| Error::not_found("key not found"))?;
        let before = guard.next_rev;
        let rev = guard.assign_revision()?;
        let op = Self::operation_id();
        if let Err(error) = self.append(
            &mut guard,
            &op,
            &rev,
            vec![(
                Event::Delete {
                    key: key.to_owned(),
                },
                Some(old.revision),
            )],
        ) {
            guard.next_rev = before;
            return Err(error);
        }
        guard.map.remove(key);
        Ok(())
    }
    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        if start >= end {
            return Ok(());
        }
        let bounds = (
            std::ops::Bound::Included(start),
            std::ops::Bound::Excluded(end),
        );
        if guard.map.range::<str, _>(bounds).next().is_none() {
            return Ok(());
        }
        let before = guard.next_rev;
        let revision = guard.assign_revision()?;
        let operation_id = Self::operation_id();
        let Inner { map, log, .. } = &mut *guard;
        let items = map.range::<str, _>(bounds).map(|(_, item)| item);
        if let Err(error) = log.append_deletions(&operation_id, &revision, items) {
            guard.next_rev = before;
            return Err(error);
        }
        while let Some(key) = guard
            .map
            .range::<str, _>(bounds)
            .next()
            .map(|(key, _)| key.clone())
        {
            guard.map.remove(&key);
        }
        self.notify.notify_waiters();
        Ok(())
    }
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let now = SystemTime::now();
        let guard = self.inner.lock();
        let mut out = Vec::new();
        for (_, item) in guard.map.range(start.to_owned()..end.to_owned()) {
            if !item.is_expired(now) {
                out.push(item.clone());
                if limit != 0 && out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }
    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let current = guard
            .map
            .get(&expected.key)
            .filter(|i| !i.is_expired(SystemTime::now()))
            .filter(|i| i.revision == expected.revision)
            .cloned()
            .ok_or_else(|| Error::already_exists("compare-and-swap revision mismatch"))?;
        let before = guard.next_rev;
        let rev = guard.assign_revision()?;
        replace.key = expected.key;
        replace.revision = rev.clone();
        if let Err(error) = self.append(
            &mut guard,
            &Self::operation_id(),
            &rev,
            vec![(Event::Put(replace.clone()), Some(current.revision))],
        ) {
            guard.next_rev = before;
            return Err(error);
        }
        guard.map.insert(replace.key.clone(), replace.clone());
        Ok(replace)
    }
    async fn watermark(&self, checks: &[Condition]) -> Result<crate::BackendWatermark> {
        let observed_at = tokio::time::Instant::now();
        let guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let now = SystemTime::now();
        for check in checks {
            let live = guard
                .map
                .get(batch_key(check))
                .filter(|item| !item.is_expired(now));
            let valid = match check {
                Condition::Absent { .. } => live.is_none(),
                Condition::Present { .. } => live.is_some(),
                Condition::Revision { revision, .. } => {
                    live.is_some_and(|item| item.revision == *revision)
                }
            };
            if !valid {
                return Err(Error::already_exists("conditional batch check failed"));
            }
        }
        Ok(crate::BackendWatermark {
            cursor: guard.log.cursor(),
            revision: format!("{}:{}", guard.generation, guard.next_rev),
            observed_at,
        })
    }
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt> {
        let fingerprint = batch.fingerprint()?;
        let mut guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        if let Some((old, receipt)) = guard.operations.get(&batch.operation_id) {
            if old == &fingerprint {
                return Ok(receipt.clone());
            }
            return Err(Error::already_exists(
                "operation id reused with different request",
            ));
        }
        let now = SystemTime::now();
        for check in &batch.checks {
            let live = guard
                .map
                .get(batch_key(check))
                .filter(|item| !item.is_expired(now));
            let valid = match check {
                Condition::Absent { .. } => live.is_none(),
                Condition::Present { .. } => live.is_some(),
                Condition::Revision { revision, .. } => {
                    live.is_some_and(|item| item.revision == *revision)
                }
            };
            if !valid {
                return Err(Error::already_exists("conditional batch check failed"));
            }
        }
        // Expected deletion checks physical state, including expired rows and missing keys.
        // Check every mutation before allocating a revision or touching either state/log.
        for write in &batch.writes {
            if let Mutation::Delete {
                key,
                expected_revision: Some(expected),
            } = write
            {
                if !guard
                    .map
                    .get(key)
                    .is_some_and(|item| item.revision == *expected)
                {
                    return Err(Error::already_exists(
                        "conditional delete revision mismatch",
                    ));
                }
            }
        }
        let before = guard.next_rev;
        let revision = guard.assign_revision()?;
        let mut receipts = Vec::with_capacity(batch.writes.len());
        let mut events = Vec::with_capacity(batch.writes.len());
        for write in &batch.writes {
            match write {
                Mutation::Put(item) => {
                    let old = guard.map.get(&item.key);
                    let kind = if old.is_some_and(|item| !item.is_expired(now)) {
                        MutationKind::Replaced
                    } else {
                        MutationKind::Created
                    };
                    let mut stored = item.clone();
                    stored.revision = revision.clone();
                    receipts.push(MutationReceipt {
                        key: item.key.clone(),
                        revision: revision.clone(),
                        kind,
                    });
                    events.push((Event::Put(stored), old.map(|item| item.revision.clone())));
                }
                Mutation::Delete { key, .. } => {
                    if let Some(old) = guard.map.get(key) {
                        receipts.push(MutationReceipt {
                            key: key.clone(),
                            revision: revision.clone(),
                            kind: MutationKind::Deleted,
                        });
                        events.push((
                            Event::Delete { key: key.clone() },
                            Some(old.revision.clone()),
                        ));
                    }
                }
            }
        }
        if let Err(error) = guard
            .log
            .append_bounded(&batch.operation_id, &revision, events)
        {
            guard.next_rev = before;
            return Err(error);
        }
        for write in batch.writes {
            match write {
                Mutation::Put(mut item) => {
                    item.revision = revision.clone();
                    guard.map.insert(item.key.clone(), item);
                }
                Mutation::Delete { key, .. } => {
                    guard.map.remove(&key);
                }
            }
        }
        let receipt = BatchReceipt {
            operation_id: batch.operation_id.clone(),
            commit_revision: revision,
            mutations: receipts,
        };
        guard
            .operations
            .insert(batch.operation_id, (fingerprint, receipt.clone()));
        self.notify.notify_waiters();
        Ok(receipt)
    }
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch> {
        let guard = self.inner.lock();
        if guard.closed {
            return Err(Error::unavailable("backend closed"));
        }
        let (start, snapshot) = match cursor {
            Some(cursor) => {
                guard.log.validate_cursor(cursor)?;
                (cursor, None)
            }
            None => {
                let cursor = guard.log.cursor();
                let now = SystemTime::now();
                let items = guard
                    .map
                    .values()
                    .filter(|item| item.key.starts_with(prefix) && !item.is_expired(now))
                    .cloned()
                    .collect();
                (
                    cursor,
                    Some(Snapshot {
                        items,
                        revision: format!("{}:{}", guard.generation, guard.next_rev),
                        cursor,
                    }),
                )
            }
        };
        let replay = guard.log.read_after(prefix, start)?.into();
        Ok(PositionedWatch {
            snapshot,
            events: Box::new(MemWatcher {
                inner: self.inner.clone(),
                notify: self.notify.clone(),
                prefix: prefix.to_owned(),
                cursor: start,
                replay,
                loss_sent: false,
            }),
        })
    }
    async fn close(&self) -> Result<()> {
        let mut guard = self.inner.lock();
        if !guard.closed {
            guard.closed = true;
            self.notify.notify_waiters();
        }
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

struct MemWatcher {
    inner: Arc<Mutex<Inner>>,
    notify: Arc<Notify>,
    prefix: String,
    cursor: ChangeCursor,
    replay: std::collections::VecDeque<WatchEvent>,
    loss_sent: bool,
}
#[async_trait]
impl Watcher for MemWatcher {
    async fn next(&mut self) -> Option<WatchEvent> {
        loop {
            if self.loss_sent {
                return None;
            }
            let wait = self.notify.notified();
            tokio::pin!(wait);
            {
                let guard = self.inner.lock();
                wait.as_mut().enable();
                let loss = if guard.closed {
                    Some(ContinuityLoss::BackendClosed)
                } else if guard.log.validate_cursor(self.cursor).is_err() {
                    Some(
                        if guard.log.cursor().backend_parts().0 != self.cursor.backend_parts().0 {
                            ContinuityLoss::GenerationMismatch
                        } else {
                            ContinuityLoss::Overflow
                        },
                    )
                } else {
                    None
                };
                if let Some(reason) = loss {
                    self.loss_sent = true;
                    self.replay.clear();
                    return Some(WatchEvent::ContinuityLost {
                        last_cursor: self.cursor,
                        reason,
                    });
                }
                if let Some(event) = self.replay.pop_front() {
                    match &event {
                        WatchEvent::Change(change) => self.cursor = change.cursor,
                        WatchEvent::Watermark(cursor) => self.cursor = *cursor,
                        WatchEvent::ContinuityLost { last_cursor, .. } => {
                            self.cursor = *last_cursor;
                            self.loss_sent = true;
                        }
                    }
                    return Some(event);
                }
                match guard.log.read_after(&self.prefix, self.cursor) {
                    Ok(events) if !events.is_empty() => {
                        self.replay = events.into();
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        self.loss_sent = true;
                        return Some(WatchEvent::ContinuityLost {
                            last_cursor: self.cursor,
                            reason: ContinuityLoss::HistoryUnavailable,
                        });
                    }
                }
            }
            wait.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn stop_sweeper(backend: &MemoryBackend) {
        let handle = backend.sweep.lock().take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    async fn next_change(watcher: &mut dyn Watcher) -> Result<Change> {
        match tokio::time::timeout(Duration::from_secs(2), watcher.next()).await {
            Ok(Some(WatchEvent::Change(change))) => Ok(change),
            other => Err(Error::internal(format!("expected change: {other:?}"))),
        }
    }

    #[tokio::test]
    async fn expired_physical_revision_can_be_deleted() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        let old = backend
            .put(Item::new("/expired", b"old".to_vec()).with_expiry(SystemTime::UNIX_EPOCH))
            .await?;
        let receipt = backend
            .conditional_batch(Batch {
                operation_id: "expired-delete".to_owned(),
                checks: Vec::new(),
                writes: vec![Mutation::Delete {
                    key: old.key,
                    expected_revision: Some(old.revision),
                }],
            })
            .await?;
        assert_eq!(receipt.mutations[0].kind, MutationKind::Deleted);
        Ok(())
    }

    #[tokio::test]
    async fn excluded_activity_emits_watermark_and_exact_history() -> Result<()> {
        let backend = MemoryBackend::new();
        let positioned = backend.subscribe_after("/", None).await?;
        let cursor = positioned
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.cursor)
            .ok_or_else(|| Error::internal("missing snapshot"))?;
        let prior = backend.put(Item::new("/other", b"one".to_vec())).await?;
        let current = backend.put(Item::new("/watched", b"two".to_vec())).await?;
        assert_ne!(prior.revision, current.revision);
        let mut replay = backend
            .subscribe_after("/watched", Some(cursor))
            .await?
            .events;
        assert!(matches!(
            replay.next().await,
            Some(WatchEvent::Watermark(_))
        ));
        match replay.next().await {
            Some(WatchEvent::Change(change)) => {
                assert_eq!(change.event, Event::Put(current));
                assert_eq!(change.previous_revision, None);
            }
            _ => return Err(Error::internal("missing watched change")),
        }
        Ok(())
    }

    #[tokio::test]
    async fn close_reports_terminal_loss_once() -> Result<()> {
        let backend = MemoryBackend::new();
        let mut watch = backend.subscribe_after("/", None).await?.events;
        backend.close().await?;
        assert!(matches!(
            watch.next().await,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::BackendClosed,
                ..
            })
        ));
        assert!(watch.next().await.is_none());
        Ok(())
    }

    #[test]
    fn replay_enforces_aggregate_byte_bound() -> Result<()> {
        let generation = uuid::Uuid::new_v4();
        let mut log = LocalChangeLog::new(generation);
        let payload = vec![1; 350_000];
        log.append_batch(
            "one",
            "r1",
            vec![(Event::Put(Item::new("/a", payload.clone())), None)],
        )?;
        log.append_batch(
            "two",
            "r2",
            vec![(Event::Put(Item::new("/b", payload)), None)],
        )?;
        let events = log.read_after("/", ChangeCursor::from_backend_parts(generation, 0))?;
        assert_eq!(events.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn large_delete_range_uses_one_revision() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        let mut previous = BTreeMap::new();
        for index in 0..1025 {
            let item = backend
                .put(Item::new(format!("/bulk/{index:04}"), vec![1]))
                .await?;
            previous.insert(item.key, item.revision);
        }
        let positioned = backend.subscribe_after("/", None).await?;
        let cursor = positioned
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?
            .cursor;
        backend.delete_range("/bulk/", "/bulk/\u{10ffff}").await?;
        let mut events = backend.subscribe_after("/", Some(cursor)).await?.events;
        let mut revisions = std::collections::BTreeSet::new();
        let mut operations = std::collections::BTreeSet::new();
        for _ in 0..1025 {
            let change = next_change(events.as_mut()).await?;
            let Event::Delete { key } = change.event else {
                return Err(Error::internal("expected deletion"));
            };
            assert_eq!(change.previous_revision, previous.remove(&key));
            revisions.insert(change.commit_revision);
            operations.insert(change.operation_id);
        }
        assert!(previous.is_empty());
        assert_eq!(revisions.len(), 1);
        assert_eq!(operations.len(), 1);
        assert!(backend
            .get_range("/bulk/", "/bulk/\u{10ffff}", 0)
            .await?
            .is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn retention_loss_is_terminal_and_reset_recovers() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        let positioned = backend.subscribe_after("/", None).await?;
        let initial = positioned
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?
            .cursor;
        let mut old = positioned.events;
        for index in 0..=crate::MEMORY_LOG_MAX_EVENTS {
            backend
                .put(Item::new(format!("/retained/{index}"), Vec::new()))
                .await?;
        }
        assert!(matches!(old.next().await, Some(WatchEvent::ContinuityLost {
            last_cursor, reason: ContinuityLoss::Overflow,
        }) if last_cursor == initial));
        assert!(old.next().await.is_none());
        assert!(matches!(
            backend.subscribe_after("/", Some(initial)).await,
            Err(Error::HistoryUnavailable(_))
        ));
        let reset = backend.subscribe_after("/", None).await?;
        assert_eq!(
            reset
                .snapshot
                .ok_or_else(|| Error::internal("missing reset"))?
                .items
                .len(),
            crate::MEMORY_LOG_MAX_EVENTS + 1
        );
        let mut fresh = reset.events;
        let item = backend.put(Item::new("/resumed", vec![1])).await?;
        assert_eq!(next_change(fresh.as_mut()).await?.event, Event::Put(item));
        Ok(())
    }

    #[test]
    fn byte_retention_invalidates_old_history_before_event_cap() -> Result<()> {
        let mut log = LocalChangeLog::new(uuid::Uuid::new_v4());
        let initial = log.cursor();
        for index in 0..100 {
            log.append_batch(
                "bytes",
                &format!("r{index}"),
                vec![(Event::Put(Item::new("/bytes", vec![1; 350_000])), None)],
            )?;
        }
        assert!(matches!(
            log.validate_cursor(initial),
            Err(Error::HistoryUnavailable(_))
        ));
        assert!(log.entries.len() < 100);
        assert!(log.entries.len() < crate::MEMORY_LOG_MAX_EVENTS);
        assert!(log.bytes <= crate::MEMORY_LOG_MAX_BYTES);
        Ok(())
    }

    #[tokio::test]
    async fn oversized_mutations_preserve_state_revision_and_cursor() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        backend.put(Item::new("/existing", vec![1])).await?;
        let before = backend
            .subscribe_after("/", None)
            .await?
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?;
        assert!(backend
            .put(Item::new("/existing", vec![255; 400_000]))
            .await
            .is_err());
        assert!(backend
            .conditional_batch(Batch {
                operation_id: "oversized-atomic".to_owned(),
                checks: Vec::new(),
                writes: vec![
                    Mutation::Put(Item::new("/partial", vec![1])),
                    Mutation::Put(Item::new("/oversized", vec![255; 400_000])),
                ],
            })
            .await
            .is_err());
        let after = backend
            .subscribe_after("/", None)
            .await?
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?;
        assert_eq!(after.items, before.items);
        assert_eq!(after.revision, before.revision);
        assert_eq!(after.cursor, before.cursor);
        Ok(())
    }

    #[tokio::test]
    async fn dropping_backend_discards_buffered_changes_and_reports_loss() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        let initial = backend
            .subscribe_after("/", None)
            .await?
            .snapshot
            .ok_or_else(|| Error::internal("missing snapshot"))?
            .cursor;
        backend.put(Item::new("/buffered", vec![1])).await?;
        let mut watcher = backend.subscribe_after("/", Some(initial)).await?.events;
        drop(backend);
        let event = tokio::time::timeout(Duration::from_secs(1), watcher.next())
            .await
            .map_err(|_| Error::internal("drop did not wake watcher"))?;
        assert!(matches!(
            event,
            Some(WatchEvent::ContinuityLost {
                reason: ContinuityLoss::BackendClosed,
                ..
            })
        ));
        assert!(watcher.next().await.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn large_ttl_sweep_uses_one_revision_and_exact_prior_values() -> Result<()> {
        let backend = MemoryBackend::new();
        stop_sweeper(&backend).await;
        let mut previous = BTreeMap::new();
        for index in 0..1025 {
            let item = backend
                .put(
                    Item::new(format!("/ttl/{index:04}"), vec![1])
                        .with_expiry(SystemTime::UNIX_EPOCH),
                )
                .await?;
            previous.insert(item.key, item.revision);
        }
        let mut events = backend.subscribe_after("/ttl/", None).await?.events;
        *backend.sweep.lock() = Some(tokio::spawn(sweep_loop(Arc::downgrade(&backend))));
        let mut revisions = std::collections::BTreeSet::new();
        let mut operations = std::collections::BTreeSet::new();
        for _ in 0..1025 {
            let change = next_change(events.as_mut()).await?;
            let Event::Delete { key } = change.event else {
                return Err(Error::internal("expected TTL deletion"));
            };
            assert_eq!(change.previous_revision, previous.remove(&key));
            revisions.insert(change.commit_revision);
            operations.insert(change.operation_id);
        }
        assert!(previous.is_empty());
        assert_eq!(revisions.len(), 1);
        assert_eq!(operations.len(), 1);
        backend.close().await
    }
}

//! In-memory [`Backend`] adapter for tests and single-process deployments.
//!
//! A `BTreeMap` holds items under a `parking_lot::Mutex` (no lock held across an `.await`), and a
//! `tokio::sync::broadcast` channel fans change events out to watchers. TTL is enforced lazily on
//! reads and by a periodic sweep task that also emits `Delete` events for expired keys.

use crate::{Backend, Event, Item, Watcher};
use async_trait::async_trait;
use parking_lot::Mutex;
use pw_errs::{Error, Result};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

const BROADCAST_CAPACITY: usize = 1024;
const SWEEP_INTERVAL: Duration = Duration::from_millis(200);

struct Inner {
    map: BTreeMap<String, Item>,
    next_rev: u64,
}

impl Inner {
    fn assign_revision(&mut self) -> String {
        self.next_rev += 1;
        self.next_rev.to_string()
    }
}

/// In-memory backend. Cheap to clone via the shared `Arc` internals.
pub struct MemoryBackend {
    inner: Arc<Mutex<Inner>>,
    tx: broadcast::Sender<Event>,
    sweep: Mutex<Option<JoinHandle<()>>>,
}

impl MemoryBackend {
    /// Construct a backend and start its TTL sweep task. Must be called within a tokio runtime.
    pub fn new() -> Arc<Self> {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let inner = Arc::new(Mutex::new(Inner {
            map: BTreeMap::new(),
            next_rev: 0,
        }));
        let backend = Arc::new(MemoryBackend {
            inner: inner.clone(),
            tx: tx.clone(),
            sweep: Mutex::new(None),
        });
        let handle = tokio::spawn(sweep_loop(inner, tx));
        *backend.sweep.lock() = Some(handle);
        backend
    }

    fn emit(&self, event: Event) {
        // No receivers is not an error: events for an unwatched prefix are simply dropped.
        match self.tx.send(event) {
            Ok(_) | Err(broadcast::error::SendError(_)) => {}
        }
    }
}

async fn sweep_loop(inner: Arc<Mutex<Inner>>, tx: broadcast::Sender<Event>) {
    let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        ticker.tick().await;
        let now = SystemTime::now();
        let expired: Vec<String> = {
            let mut guard = inner.lock();
            let keys: Vec<String> = guard
                .map
                .iter()
                .filter(|(_, item)| item.is_expired(now))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &keys {
                guard.map.remove(k);
            }
            keys
        };
        for key in expired {
            match tx.send(Event::Delete { key }) {
                Ok(_) | Err(broadcast::error::SendError(_)) => {}
            }
        }
    }
}

impl Drop for MemoryBackend {
    fn drop(&mut self) {
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
    }
}

#[async_trait]
impl Backend for MemoryBackend {
    async fn create(&self, mut item: Item) -> Result<Item> {
        let now = SystemTime::now();
        let mut guard = self.inner.lock();
        if let Some(existing) = guard.map.get(&item.key) {
            if !existing.is_expired(now) {
                return Err(Error::already_exists(format!("key exists: {}", item.key)));
            }
        }
        item.revision = guard.assign_revision();
        guard.map.insert(item.key.clone(), item.clone());
        drop(guard);
        self.emit(Event::Put(item.clone()));
        Ok(item)
    }

    async fn put(&self, mut item: Item) -> Result<Item> {
        let mut guard = self.inner.lock();
        item.revision = guard.assign_revision();
        guard.map.insert(item.key.clone(), item.clone());
        drop(guard);
        self.emit(Event::Put(item.clone()));
        Ok(item)
    }

    async fn get(&self, key: &str) -> Result<Item> {
        let now = SystemTime::now();
        let guard = self.inner.lock();
        match guard.map.get(key) {
            Some(item) if !item.is_expired(now) => Ok(item.clone()),
            _ => Err(Error::not_found(format!("key not found: {key}"))),
        }
    }

    async fn delete(&self, key: &str) -> Result<()> {
        let removed = {
            let mut guard = self.inner.lock();
            guard.map.remove(key)
        };
        match removed {
            Some(_) => {
                self.emit(Event::Delete {
                    key: key.to_string(),
                });
                Ok(())
            }
            None => Err(Error::not_found(format!("key not found: {key}"))),
        }
    }

    async fn delete_range(&self, start: &str, end: &str) -> Result<()> {
        let removed: Vec<String> = {
            let mut guard = self.inner.lock();
            let keys: Vec<String> = guard
                .map
                .range(start.to_string()..end.to_string())
                .map(|(k, _)| k.clone())
                .collect();
            for k in &keys {
                guard.map.remove(k);
            }
            keys
        };
        for key in removed {
            self.emit(Event::Delete { key });
        }
        Ok(())
    }

    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>> {
        let now = SystemTime::now();
        let guard = self.inner.lock();
        let mut out = Vec::new();
        for (_, item) in guard.map.range(start.to_string()..end.to_string()) {
            if item.is_expired(now) {
                continue;
            }
            out.push(item.clone());
            if limit != 0 && out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    async fn compare_and_swap(&self, expected: Item, mut replace: Item) -> Result<Item> {
        let now = SystemTime::now();
        let mut guard = self.inner.lock();
        match guard.map.get(&expected.key) {
            Some(current) if !current.is_expired(now) && current.revision == expected.revision => {
                replace.revision = guard.assign_revision();
                replace.key = expected.key.clone();
                guard.map.insert(replace.key.clone(), replace.clone());
                drop(guard);
                self.emit(Event::Put(replace.clone()));
                Ok(replace)
            }
            _ => Err(Error::already_exists(format!(
                "compare-and-swap revision mismatch: {}",
                expected.key
            ))),
        }
    }

    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>> {
        Ok(Box::new(MemWatcher {
            rx: self.tx.subscribe(),
            prefix: prefix.to_string(),
        }))
    }

    async fn close(&self) -> Result<()> {
        if let Some(handle) = self.sweep.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

struct MemWatcher {
    rx: broadcast::Receiver<Event>,
    prefix: String,
}

#[async_trait]
impl Watcher for MemWatcher {
    async fn next(&mut self) -> Option<Event> {
        loop {
            match self.rx.recv().await {
                Ok(event) if event.key().starts_with(&self.prefix) => return Some(event),
                Ok(_) => continue,
                // A slow watcher that lagged keeps going from the next available event.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

//! Pluggable key-value storage abstraction (design.md §3.2; Requirement 18).
//!
//! All cluster state flows through [`Backend`]. Keys are slash-separated paths; every [`Item`]
//! carries an opaque `revision` for optimistic concurrency via [`Backend::compare_and_swap`].
//! [`Backend::watch`] streams [`Event`]s for a key prefix. Every adapter must pass
//! [`backendtest::run_conformance`].
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::Result;
use std::time::SystemTime;

pub mod backendtest;
pub mod memory;

pub use memory::MemoryBackend;

/// A stored key-value item with a revision and optional expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub key: String,
    pub value: Vec<u8>,
    /// Backend-assigned opaque revision. Empty for items the caller is about to write.
    pub revision: String,
    /// Absolute expiry; `None` means no TTL.
    pub expires: Option<SystemTime>,
}

impl Item {
    /// Create an item with no revision and no expiry.
    pub fn new(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Item {
            key: key.into(),
            value: value.into(),
            revision: String::new(),
            expires: None,
        }
    }

    /// Builder: set an absolute expiry.
    pub fn with_expiry(mut self, at: SystemTime) -> Self {
        self.expires = Some(at);
        self
    }

    /// Whether this item is expired relative to `now`.
    pub fn is_expired(&self, now: SystemTime) -> bool {
        match self.expires {
            Some(at) => now >= at,
            None => false,
        }
    }
}

/// A change event delivered by a [`Watcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Put(Item),
    Delete { key: String },
}

impl Event {
    /// The key this event concerns (used for prefix filtering).
    pub fn key(&self) -> &str {
        match self {
            Event::Put(item) => &item.key,
            Event::Delete { key } => key,
        }
    }
}

/// A streaming subscription to backend changes for a key prefix.
#[async_trait]
pub trait Watcher: Send {
    /// The next event, or `None` once the backend is closed.
    async fn next(&mut self) -> Option<Event>;
}

/// The key-value storage contract. All cluster state lives behind this trait.
#[async_trait]
pub trait Backend: Send + Sync {
    /// Insert an item, failing with [`pw_errs::Error::AlreadyExists`] if the key is present.
    /// This is the atomic primitive used for single-use token consumption.
    async fn create(&self, item: Item) -> Result<Item>;
    /// Upsert an item, assigning a fresh revision.
    async fn put(&self, item: Item) -> Result<Item>;
    /// Fetch an item, failing with [`pw_errs::Error::NotFound`] if absent or expired.
    async fn get(&self, key: &str) -> Result<Item>;
    /// Delete an item, failing with [`pw_errs::Error::NotFound`] if absent.
    async fn delete(&self, key: &str) -> Result<()>;
    /// Delete all keys in the half-open range `[start, end)`.
    async fn delete_range(&self, start: &str, end: &str) -> Result<()>;
    /// Return items in the half-open range `[start, end)`, sorted by key. `limit == 0` means no
    /// limit. Expired items are skipped.
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>>;
    /// Replace `expected` with `replace` only if the current revision matches `expected.revision`.
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item>;
    /// Subscribe to `Put`/`Delete` events for keys under `prefix`.
    async fn watch(&self, prefix: &str) -> Result<Box<dyn Watcher>>;
    /// Release resources held by the backend.
    async fn close(&self) -> Result<()>;
}

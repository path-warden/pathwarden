//! Pluggable key-value storage abstraction (design.md §3.2; Requirement 18).
//!
//! All cluster state flows through [`Backend`]. Keys are slash-separated paths; every [`Item`]
//! carries an opaque `revision` for optimistic concurrency via [`Backend::compare_and_swap`].
//! [`Backend::subscribe_after`] atomically positions snapshots and recoverable change streams.
//! Adapter behavior is exercised by [`backendtest::run_conformance`].
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use pw_errs::Result;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

pub mod authority;
pub mod backendtest;
pub mod memory;

pub use memory::MemoryBackend;

/// Round an authority deadline down to the millisecond precision of durable backends.
/// Use the returned instant in both the serialized record and its item expiry.
pub fn canonical_expiry(at: SystemTime) -> Result<SystemTime> {
    let elapsed = at.duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| pw_errs::Error::bad_parameter("expiry precedes Unix epoch"))?;
    let millis = i64::try_from(elapsed.as_millis())
        .map_err(|_| pw_errs::Error::bad_parameter("expiry exceeds durable timestamp range"))?;
    std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_millis(millis as u64))
        .ok_or_else(|| pw_errs::Error::bad_parameter("expiry exceeds system timestamp range"))
}

/// A stored key-value item with a revision and optional expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub key: String,
    pub value: Vec<u8>,
    /// Backend-assigned opaque revision. Empty for items the caller is about to write.
    pub revision: String,
    /// Absolute expiry; `None` means no TTL.
    pub expires: Option<SystemTime>,
}

/// Atomic predicates and writes submitted as one operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    pub operation_id: String,
    pub checks: Vec<Condition>,
    pub writes: Vec<Mutation>,
}

impl Batch {
    /// Validate the bounded request and hash its canonical representation without copying values
    /// into another buffer or retaining secret-bearing request bytes in the operation ledger.
    pub fn fingerprint(&self) -> Result<String> {
        use sha2::Digest;
        if self.operation_id.is_empty() {
            return Err(pw_errs::Error::bad_parameter(
                "operation id must not be empty",
            ));
        }
        if self.writes.len() > 1024 {
            return Err(pw_errs::Error::bad_parameter(
                "batch exceeds 1024 mutations",
            ));
        }
        let mut keys: Vec<&str> = self
            .writes
            .iter()
            .map(|mutation| match mutation {
                Mutation::Put(item) => item.key.as_str(),
                Mutation::Delete { key, .. } => key.as_str(),
            })
            .collect();
        keys.sort_unstable();
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(pw_errs::Error::bad_parameter(
                "batch contains duplicate write key",
            ));
        }
        let mut writer = FingerprintWriter {
            digest: sha2::Sha256::new(),
            bytes: 0,
        };
        serde_json::to_writer(&mut writer, self).map_err(|error| {
            pw_errs::Error::bad_parameter(format!("invalid or oversized batch: {error}"))
        })?;
        Ok(format!("{:x}", writer.digest.finalize()))
    }
}

struct FingerprintWriter {
    digest: sha2::Sha256,
    bytes: usize,
}

impl std::io::Write for FingerprintWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        if bytes.len() > 1024 * 1024 - self.bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "batch exceeds 1 MiB",
            ));
        }
        self.digest.update(bytes);
        self.bytes += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    Absent { key: String },
    Present { key: String },
    Revision { key: String, revision: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mutation {
    Put(Item),
    Delete {
        key: String,
        expected_revision: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationKind {
    Created,
    Replaced,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationReceipt {
    pub key: String,
    pub revision: String,
    pub kind: MutationKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReceipt {
    pub operation_id: String,
    pub commit_revision: String,
    pub mutations: Vec<MutationReceipt>,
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

/// The payload of a committed key mutation, carried with its identity by [`Change`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Opaque position in one backend generation. Consumers retain and return this token unchanged;
/// sequence gaps do not imply loss because a subscription can exclude unrelated keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCursor {
    generation: uuid::Uuid,
    sequence: u64,
}

impl ChangeCursor {
    /// Adapter construction seam; application consumers must not fabricate positions.
    #[doc(hidden)]
    pub fn from_backend_parts(generation: uuid::Uuid, sequence: u64) -> Self {
        Self {
            generation,
            sequence,
        }
    }

    /// Adapter validation seam; application consumers must not infer continuity from arithmetic.
    #[doc(hidden)]
    pub fn backend_parts(self) -> (uuid::Uuid, u64) {
        (self.generation, self.sequence)
    }

    /// A used backend is not fresh even if every application row has since been removed.
    pub fn has_history(self) -> bool {
        self.sequence != 0
    }

    /// Whether two positions belong to the same backend generation.
    pub fn same_generation(self, other: Self) -> bool {
        self.generation == other.generation
    }

    /// Whether this position has reached another position in the same generation.
    ///
    /// This compares position only and does not prove continuity of the intervening history.
    pub fn has_reached(self, other: Self) -> bool {
        self.same_generation(other) && self.sequence >= other.sequence
    }
}

/// A fresh, serialized backend observation used to establish authority continuity.
#[derive(Debug, Clone)]
pub struct BackendWatermark {
    pub cursor: ChangeCursor,
    pub revision: String,
    pub observed_at: tokio::time::Instant,
}

/// An exact committed transition, never reconstructed from a later current row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub cursor: ChangeCursor,
    pub operation_id: String,
    pub commit_revision: String,
    pub event: Event,
    /// The prior physical row revision, including the deleted row revision when known.
    pub previous_revision: Option<String>,
}

impl Change {
    /// Validate the serialized change bound without first allocating the encoded payload.
    pub fn encoded_len(&self) -> Result<usize> {
        let mut writer = ChangeSizeWriter { bytes: 0 };
        serde_json::to_writer(&mut writer, self).map_err(|error| {
            pw_errs::Error::bad_parameter(format!("invalid or oversized change: {error}"))
        })?;
        Ok(writer.bytes)
    }
}

struct ChangeSizeWriter {
    bytes: usize,
}

impl std::io::Write for ChangeSizeWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_REPLAY_BYTES - self.bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "change exceeds 1 MiB",
            ));
        }
        self.bytes += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Maximum encoded bytes buffered by a change replay request.
pub const MAX_REPLAY_BYTES: usize = 1024 * 1024;
/// Maximum records fetched by a change replay request.
pub const MAX_REPLAY_EVENTS: usize = 1024;
pub const MEMORY_LOG_MAX_EVENTS: usize = 10_000;
pub const MEMORY_LOG_MAX_BYTES: usize = 64 * 1024 * 1024;
pub const DURABLE_LOG_MAX_BYTES: u64 = 1024 * 1024 * 1024;
pub const DURABLE_LOG_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Complete sorted live state at the same serialized point as the tail cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub items: Vec<Item>,
    pub revision: String,
    pub cursor: ChangeCursor,
}

/// Why a stream can no longer attest to continuity. No reason permits silent continuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContinuityLoss {
    Overflow,
    Disconnected,
    MalformedNotification,
    GenerationMismatch,
    HistoryUnavailable,
    BackendClosed,
    BackendUnavailable,
    OrderingUncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchEvent {
    Change(Change),
    /// Advance across excluded-key activity without inventing a matching key mutation.
    Watermark(ChangeCursor),
    /// Terminal: the next call returns `None`; invalidate dependent authority immediately.
    ContinuityLost {
        last_cursor: ChangeCursor,
        reason: ContinuityLoss,
    },
}

pub struct PositionedWatch {
    /// Present for a reset subscription; absent when replaying a supplied cursor.
    pub snapshot: Option<Snapshot>,
    pub events: Box<dyn Watcher>,
}

/// A streaming subscription to backend changes for a key prefix.
#[async_trait]
pub trait Watcher: Send {
    /// The next committed change, watermark, or terminal continuity loss. A backend shutdown
    /// reports loss before returning `None`; consumers must never treat closure as healthy.
    async fn next(&mut self) -> Option<WatchEvent>;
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
    /// Atomically capture sorted live state and its tail (`None`), or replay strictly after a
    /// retained cursor (`Some`). An unavailable generation/history returns
    /// [`pw_errs::Error::HistoryUnavailable`], requiring a fresh reset subscription.
    async fn subscribe_after(
        &self,
        prefix: &str,
        cursor: Option<ChangeCursor>,
    ) -> Result<PositionedWatch>;
    /// Atomically evaluate checks and apply writes, with durable operation deduplication.
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt>;
    /// Read and validate conditions at one serialized authoritative point without writing.
    async fn watermark(&self, checks: &[Condition]) -> Result<BackendWatermark>;
    /// Release resources held by the backend.
    async fn close(&self) -> Result<()>;
}

#[cfg(test)]
mod batch_tests {
    use super::*;

    #[test]
    fn fingerprint_bounds_and_predicate_overlap() -> Result<()> {
        let mut batch = Batch {
            operation_id: "bounded".to_string(),
            checks: vec![Condition::Absent {
                key: "/key".to_string(),
            }],
            writes: vec![Mutation::Put(Item::new("/key", b"value".to_vec()))],
        };
        let fingerprint = batch.fingerprint()?;
        assert_eq!(fingerprint.len(), 64);
        assert_eq!(batch.fingerprint()?, fingerprint);
        batch
            .writes
            .push(Mutation::Put(Item::new("/key", b"duplicate".to_vec())));
        assert!(matches!(
            batch.fingerprint(),
            Err(pw_errs::Error::BadParameter(_))
        ));
        batch.writes.pop();
        batch.checks = vec![Condition::Revision {
            key: "/key".to_string(),
            revision: "x".repeat(1024 * 1024),
        }];
        assert!(matches!(
            batch.fingerprint(),
            Err(pw_errs::Error::BadParameter(_))
        ));
        batch.checks.clear();
        batch.writes = (0..1025)
            .map(|index| Mutation::Put(Item::new(format!("/{index}"), Vec::new())))
            .collect();
        assert!(matches!(
            batch.fingerprint(),
            Err(pw_errs::Error::BadParameter(_))
        ));
        Ok(())
    }
}

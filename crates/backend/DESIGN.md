# pw-backend — Design

## Purpose
`pw-backend` defines the pluggable key-value storage abstraction through which **all** cluster
state in pathwarden flows (design.md §3.2; Requirement 18). It declares the core `Backend` trait
plus its supporting value types (`Item`, `Event`, `Watcher`), ships an in-process reference
implementation (`MemoryBackend`), and provides the shared conformance suite (`run_conformance`)
that every storage adapter — sqlite, postgres, dynamo — must pass. Keys are slash-separated paths;
every item carries an opaque `revision` for optimistic concurrency, and watchers stream changes for
a key prefix.

## Public API

### `Item`
A stored key-value pair with a revision and optional absolute expiry.

```rust
pub struct Item {
    pub key: String,
    pub value: Vec<u8>,
    pub revision: String,            // backend-assigned; empty before a write
    pub expires: Option<SystemTime>, // None == no TTL
}

impl Item {
    pub fn new(key: impl Into<String>, value: impl Into<Vec<u8>>) -> Self;
    pub fn with_expiry(mut self, at: SystemTime) -> Self;       // builder
    pub fn is_expired(&self, now: SystemTime) -> bool;          // now >= expires
}
```

### `Event`
The payload of a committed `Change`, not an independently positioned stream record.

```rust
pub enum Event {
    Put(Item),
    Delete { key: String },
}

impl Event {
    pub fn key(&self) -> &str; // the key the event concerns (used for prefix filtering)
}
```

### `Watcher`
A positioned stream of exact changes, excluded-prefix watermarks, and terminal continuity loss.

```rust
#[async_trait]
pub trait Watcher: Send {
    async fn next(&mut self) -> Option<WatchEvent>;
}
```

`ChangeCursor` is opaque and generation-scoped. `Change` contains the cursor, operation ID,
commit revision, exact `Event`, and prior physical row revision. Consumers retain cursors unchanged;
arithmetic gaps do not imply missing changes because prefix subscriptions exclude unrelated keys.
`WatchEvent::ContinuityLost` is emitted once, followed by `None`; consumers invalidate authority and
reset with `subscribe_after(prefix, None)` rather than continuing from an incomplete stream.

### `AuthorityWatch`
Drives replay and fresh watermark checks within the original continuity deadline.
Cancelling `next()` after a heartbeat becomes due retains the pending freshness check:
the next call retries it immediately instead of waiting for another heartbeat interval.
Cancellation does not renew authority or extend the deadline; a successful fresh
watermark read is still required. This matters when a session selects the watch
against its independent wall-clock expiry checks.

### `Backend`
The storage contract. All cluster state lives behind this trait.

```rust
#[async_trait]
pub trait Backend: Send + Sync {
    async fn create(&self, item: Item) -> Result<Item>;
    async fn put(&self, item: Item) -> Result<Item>;
    async fn get(&self, key: &str) -> Result<Item>;
    async fn delete(&self, key: &str) -> Result<()>;
    async fn delete_range(&self, start: &str, end: &str) -> Result<()>;
    async fn get_range(&self, start: &str, end: &str, limit: usize) -> Result<Vec<Item>>;
    async fn compare_and_swap(&self, expected: Item, replace: Item) -> Result<Item>;
    async fn conditional_batch(&self, batch: Batch) -> Result<BatchReceipt>;
    async fn subscribe_after(&self, prefix: &str, cursor: Option<ChangeCursor>) -> Result<PositionedWatch>;
    async fn close(&self) -> Result<()>;
}
```

Method contract:
- `create` — insert; fails `Error::AlreadyExists` if the key is present. The atomic primitive used
  for single-use token consumption.
- `put` — upsert, assigning a fresh revision.
- `get` — fetch; fails `Error::NotFound` if absent or expired.
- `delete` — remove; fails `Error::NotFound` if absent.
- `delete_range` / `get_range` — operate on the half-open key range `[start, end)`. `get_range`
  returns items sorted ascending by key, skips expired items, and treats `limit == 0` as no limit.
- `compare_and_swap` — replace the row only if its current revision equals `expected.revision`;
  otherwise fails `Error::AlreadyExists`.
- `conditional_batch` — checks and writes share one commit point; exact operation retries return
  the original receipt, while changed content under the same operation ID conflicts.
- `subscribe_after(None)` — atomically returns a prefix snapshot, revision, and tail cursor.
  `Some(cursor)` replays strictly after that position without requiring a snapshot.
  `HistoryUnavailable` requires a reset; no partial replay is presented as complete history.

### `MemoryBackend`
Re-exported at the crate root (`pub use memory::MemoryBackend`). Reference in-process adapter.

### `backendtest::run_conformance`
```rust
pub async fn run_conformance(b: &dyn Backend) -> Result<()>;
```
The shared adapter test suite (see Testing).

## Architecture & Implementation

### Storage model
The trait is store-agnostic. The reference `MemoryBackend` holds items in a
`BTreeMap<String, Item>` behind a `parking_lot::Mutex` (never held across an `.await`), wrapped in
an `Arc` so the backend is cheap to clone. Ordered key iteration over the `BTreeMap` gives the
sorted range semantics for free.

### Revision / CAS semantics
Revisions combine a backend generation UUID and a monotonic counter; they remain opaque to callers.
The state map, operation receipts, revision allocation, and change log share one lock. Failed
preflight changes neither the state nor its revision/cursor. Logical batches, range deletes, and
TTL sweeps publish one commit revision even when their changes span multiple replay pages.
`compare_and_swap` reads the current item under the lock and only writes (assigning a fresh
revision and forcing `replace.key = expected.key`) when the live row is non-expired **and** its
revision matches `expected.revision`; otherwise it returns `Error::AlreadyExists`.

### TTL handling
Expiry is absolute (`SystemTime`). Enforcement is twofold:
1. **Lazy on read** — `get`, `get_range`, `create`, and `compare_and_swap` all check
   `is_expired(now)` and treat expired rows as absent. An already-past expiry is therefore
   invisible immediately. `create` additionally lets a fresh insert reclaim a key whose existing
   row has expired.
2. **Periodic sweep** — `MemoryBackend::new` spawns `sweep_loop`, a tokio task ticking every
   `SWEEP_INTERVAL` (200 ms). Each tick scans the map under the lock, removes expired keys, and
   emits a `Delete` event for each so watchers observe expiry. The `JoinHandle` is stored and
   aborted on `close` and on `Drop`.

### Range-query encoding
Ranges are half-open `[start, end)` over raw key strings, mapped directly onto
`BTreeMap::range(start..end)`. Callers bound a prefix by choosing an `end` that is the smallest
string greater than every key under the prefix (the conformance suite uses e.g. `"/conf/range0"`,
exploiting `'0' > '/'`).

### Positioned changes and notification
The memory adapter keeps an append-only log bounded by 10,000 events and 64 MiB of encoded changes,
whichever limit is reached first. Snapshot selection and the tail cursor are captured under the
same state/log mutex. `Notify` wakes readers; it is not the source of event contents.

Each replay page is bounded before cloning by 1,024 events and 1 MiB. Large deletions preflight
borrowed rows and publish bounded records under the same lock, without allocating a complete
range-sized event vector. Prefix watchers receive watermarks for excluded activity. Falling behind
retention, changing generation, closing, or dropping the backend produces terminal continuity loss.
Buffered changes do not override a closed backend.

## Key Design Decisions & Rationale
- **Opaque string revision rather than a typed integer** — adapters back different stores
  (in-memory counter, SQL `revision TEXT`, DynamoDB `S`) and an opaque token keeps the trait
  uniform while still enabling CAS.
- **`create` as a distinct atomic primitive** — single-use tokens need an insert-if-absent that
  cannot race; making it a first-class method lets each adapter map it to its native atomic
  (unique-constraint insert, `ON CONFLICT DO NOTHING`, conditional `put_item`).
- **Lazy + sweep TTL** — lazy expiry guarantees correctness on every read without waiting for a
  timer; the sweep exists so that watchers receive `Delete` events for expired keys and so storage
  is actually reclaimed.
- **Log-backed watch, notifications only as wakeups** — exact historical transitions come from
  the commit log, never from a later current-row lookup. Memory uses `Notify`; SQLite polls its
  durable log; PostgreSQL combines durable replay with `LISTEN`/`NOTIFY`. Notification loss cannot
  silently manufacture or omit an apparently complete history.
- **No lock across `.await`** — memory state/log transitions finish synchronously under the mutex;
  watchers register notifications before checking state, then release the lock before waiting.
- **Strict no-panic lint gate** — `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]` and `#![forbid(unsafe_code)]`; the conformance suite uses `?` and `assert!`
  (never `.unwrap()`) so it compiles under the same gate.

## Dependencies
- **Internal:** `pw-errs` — the shared `Error`/`Result`; adapters return `Error::NotFound`,
  `Error::AlreadyExists`, `Error::Unavailable`, `Error::Internal`.
- **External:**
  - `async-trait` — async methods in the `Backend`/`Watcher` traits.
  - `tokio` — `Notify` for watcher wakeups, `task::JoinHandle` and `time::interval` for TTL sweeping.
  - `uuid`, `serde`, `serde_json` — generation identity and bounded exact change encoding.
  - `parking_lot` — fast non-async `Mutex` guarding the `BTreeMap` and the sweep handle.

## Testing
`backendtest::run_conformance(b: &dyn Backend)` is the single shared suite every adapter runs from
its own `#[tokio::test]`. All operations use `?`; value checks use `assert!`/`assert_eq!`, so the
suite never panics directly and satisfies the workspace no-panic gate. It covers, under the `/conf/`
prefix:
- `crud_roundtrip` — create assigns a revision; get returns it; put bumps the revision; delete then
  get yields `NotFound`.
- `create_is_atomic` — a second `create` on a live key returns `AlreadyExists` and leaves the value
  unchanged.
- `missing_keys_report_not_found` — `get`/`delete` of an absent key return `NotFound`.
- `range_queries` — unbounded `get_range` returns every key sorted ascending; `limit` caps the
  count.
- `delete_range_works` — `delete_range` clears a whole sub-range.
- `compare_and_swap_semantics` — a stale `expected.revision` fails with `AlreadyExists` and does not
  mutate; a correct revision succeeds and bumps the revision.
- `watch_delivers_ordered_events` — `Put(a)`, `Put(b)`, `Delete(a)` arrive in order (each `next`
  wrapped in a 2 s `timeout`).
- `ttl_expiry` — a past expiry is invisible immediately (lazy); a 50 ms-future expiry is readable,
  then gone after the sweep interval (~450 ms wait).
- Positioned snapshot races, operation replay, exact prior revisions, prefix watermarks, and explicit
  generation/history loss are shared contracts. Memory-specific tests cover event/byte retention,
  terminal close/drop, oversized mutation rollback, and range/TTL changes spanning multiple pages.

The crate's own `#[tokio::test] memory_backend_passes_conformance` runs the suite against a fresh
`MemoryBackend`.

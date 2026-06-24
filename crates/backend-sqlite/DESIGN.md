# pw-backend-sqlite — Design

## Purpose
`pw-backend-sqlite` is the SQLite implementation of `pw_backend::Backend` (design.md §3.2, §14;
Requirement 18.3). It stores all cluster state in a single `kv` table via `sqlx`, suitable for
single-node / embedded deployments. Because SQLite is single-process, it reuses the same in-process
`tokio::sync::broadcast` watch model as `MemoryBackend` rather than any database notification
mechanism. It passes `pw_backend::backendtest::run_conformance`.

## Public API

```rust
pub struct SqliteBackend { /* pool, broadcast tx, rev counter, sweep handle */ }

impl SqliteBackend {
    pub async fn open(path: &str) -> Result<Arc<Self>>; // file-backed, create_if_missing
    pub async fn memory() -> Result<Arc<Self>>;          // private in-memory db (max 1 conn)
}

#[async_trait]
impl Backend for SqliteBackend { /* create, put, get, delete, delete_range,
                                    get_range, compare_and_swap, watch, close */ }
```

`open` uses `SqliteConnectOptions::filename(path).create_if_missing(true)`. `memory` opens
`sqlite::memory:` with `max_connections(1)` so the single connection keeps the private in-memory DB
alive. Both delegate to `from_pool`, which creates the schema and spawns the TTL sweep. The watcher
type is the private `SqliteWatcher` returned as `Box<dyn Watcher>`.

## Architecture & Implementation

### Schema
One table, created idempotently on open:
```sql
CREATE TABLE IF NOT EXISTS kv (
    key      TEXT PRIMARY KEY,
    value    BLOB NOT NULL,
    revision TEXT NOT NULL,
    expires  INTEGER            -- unix milliseconds, NULL == no TTL
);
```

### Revision / CAS semantics
Revisions are produced by an `AtomicU64` (`rev`, initialized to 1) via
`fetch_add(1, Relaxed).to_string()` — process-local and monotonic, not persisted. `compare_and_swap`
forces `replace.key = expected.key`, assigns a fresh revision, then issues:
```sql
UPDATE kv SET value = ?, revision = ?, expires = ?
WHERE key = ? AND revision = ? AND (expires IS NULL OR expires > ?)
```
If `rows_affected() == 0` (revision mismatch or the row expired) it returns `Error::AlreadyExists`;
otherwise it emits `Event::Put(replace)`.

### TTL handling
Expiry is stored as **unix milliseconds** (`now_unix`, `expiry_to_unix`, `unix_to_expiry`) — not
seconds — so sub-second TTLs keep their precision and match the in-memory adapter's `SystemTime`
semantics. Enforcement is twofold:
1. **Lazy on read** — `get` checks `now >= expires` and returns `NotFound`; `get_range` filters with
   `(expires IS NULL OR expires > ?)`. `create` first runs
   `DELETE FROM kv WHERE key = ? AND expires IS NOT NULL AND expires <= ?` so an expired row does not
   block a fresh insert.
2. **Periodic sweep** — `from_pool` spawns `sweep_loop`, ticking every `SWEEP_INTERVAL` (200 ms). It
   `SELECT key`s the expired rows, deletes them with
   `DELETE FROM kv WHERE expires IS NOT NULL AND expires <= ?`, and broadcasts a `Delete` event per
   key. DB errors during a tick are swallowed (`continue`). The `JoinHandle` is aborted on `close`
   and `Drop`.

### Method → SQL mapping
- `create` — clear-expired delete, then `INSERT INTO kv (...) VALUES (?,?,?,?)`. A unique-violation
  (detected via `as_database_error().is_unique_violation()`) maps to `Error::AlreadyExists`; other
  DB errors map through `map_db`.
- `put` — `INSERT ... ON CONFLICT(key) DO UPDATE SET value = excluded.value, revision = ...,
  expires = ...` (upsert).
- `get` — `SELECT value, revision, expires FROM kv WHERE key = ?` via `fetch_optional`; `None` or
  expired ⇒ `NotFound`.
- `delete` — `DELETE FROM kv WHERE key = ?`; `rows_affected() == 0` ⇒ `NotFound`, else emit
  `Delete`.
- `delete_range` — `SELECT key`s in `[start, end)` (to know which `Delete` events to emit), then
  `DELETE ... WHERE key >= ? AND key < ?`, emitting one `Delete` per removed key.
- `get_range` — `SELECT ... WHERE key >= ? AND key < ? AND (expires IS NULL OR expires > ?)
  ORDER BY key`, with `LIMIT {limit}` interpolated when `limit != 0`. Returns items sorted ascending
  by key, expired rows excluded.

### Watch mechanism
A single `broadcast::Sender<Event>` (capacity 1024) created in `from_pool`. Every mutating method
calls `emit`, which `tx.send(event)` (errors ignored when there are no subscribers). `SqliteWatcher`
holds a `broadcast::Receiver` plus the prefix and loops `recv().await`, keeping only events whose
key `starts_with` the prefix; `Lagged` ⇒ skip, `Closed` ⇒ `None`. All notifications are in-process,
which is correct because SQLite is single-process.

## Key Design Decisions & Rationale
- **Millisecond-precision expiry** — chosen deliberately over seconds so short TTLs (the
  conformance suite uses a 50 ms expiry) round-trip faithfully and behave identically to the memory
  adapter's `SystemTime`.
- **In-process broadcast instead of a DB-native watch** — SQLite has no cross-connection
  notification and runs in one process, so the broadcast channel from `MemoryBackend` is both
  sufficient and uniform across adapters.
- **Process-local atomic revision counter** — simple and lock-free; CAS only needs revisions to be
  unique and monotonic within a running process, not durable.
- **CAS via conditional `UPDATE` + `rows_affected`** — lets SQLite enforce the revision match
  atomically in one statement instead of read-modify-write under a mutex.
- **Sweep errors are non-fatal** — a transient DB error on one tick is ignored and retried next
  tick, so the sweep task never dies on a hiccup.
- **`memory()` pins one connection** — an in-memory SQLite DB is per-connection; capping the pool at
  one connection keeps the database alive for the backend's lifetime (used by the conformance test).
- Same strict gate as the core crate: `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]`, `#![forbid(unsafe_code)]`. All `sqlx` errors funnel through `map_db` into
  `Error::Unavailable`.

## Dependencies
- **Internal:** `pw-errs` (`Error`/`Result`), `pw-backend` (the `Backend`/`Watcher`/`Item`/`Event`
  types and the conformance suite).
- **External:**
  - `sqlx` 0.8 with `default-features = false, features = ["runtime-tokio", "sqlite"]` — connection
    pool, query execution, row decoding, unique-violation detection.
  - `tokio` — `broadcast` watch channel, `task::JoinHandle` + `time::interval` for the sweep.
  - `parking_lot` — `Mutex` guarding the sweep `JoinHandle`.
  - `async-trait` — async trait impls.

## Testing
`#[tokio::test] sqlite_backend_passes_conformance` opens `SqliteBackend::memory()` and runs the full
shared `pw_backend::backendtest::run_conformance` suite (CRUD, atomic create, not-found, range
queries, delete-range, CAS, ordered watch, and TTL expiry including the ~450 ms sweep wait). No
external service is required — the test uses a private in-memory database — so it runs in the
default `cargo test` pass. The conformance test module is `#[allow(clippy::unwrap_used)]` so it may
`.unwrap()` for brevity.

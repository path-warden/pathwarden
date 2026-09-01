# pw-backend-pg — Design

## Purpose
`pw-backend-pg` is the PostgreSQL implementation of `pw_backend::Backend` (design.md §3.2, §14;
Requirement 18.3-4), for multi-instance production deployments. It mirrors the SQLite adapter's
semantics in the Postgres dialect (`$N` placeholders, `BYTEA`, `BIGINT` millisecond expiry,
`ON CONFLICT` upsert) over `sqlx`. It provides the **cross-instance coordination** the SQLite/memory
adapters cannot: revisions come from a shared sequence (globally-unique CAS), a `LISTEN`/`NOTIFY`
consumer fans watch events across instances, and the TTL sweep is leader-elected via a session
advisory lock. The adapter passes `pw_backend::backendtest::run_conformance`, and its cross-instance
two-handle guarantees are tested, gated behind a live database via the
`PATHWARD_TEST_PG_URL` environment variable.

## Public API

```rust
pub struct PgBackend { /* PgPool, broadcast tx, rev counter, sweep handle */ }

impl PgBackend {
    pub async fn connect(url: &str) -> Result<Arc<Self>>; // pool (max 5 conns) + schema init
}

#[async_trait]
impl Backend for PgBackend { /* create, put, get, delete, delete_range,
                               get_range, compare_and_swap, watch, close */ }
```

`connect` opens a `PgPoolOptions::max_connections(5)` pool, creates the `kv` table idempotently, and
spawns the TTL sweep. The watcher type is the private `PgWatcher` returned as `Box<dyn Watcher>`.

## Architecture & Implementation

### Schema
```sql
CREATE TABLE IF NOT EXISTS kv (
    key      TEXT PRIMARY KEY,
    value    BYTEA NOT NULL,
    revision TEXT NOT NULL,
    expires  BIGINT            -- unix milliseconds, NULL == no TTL
);
```

### Revision / CAS semantics
Revisions come from a Postgres **sequence** `kv_rev_seq` (created in `connect`), assigned in-statement
via `nextval('kv_rev_seq')::text` with `RETURNING revision`. Because the sequence is shared by every
instance connected to the database, revisions are **globally unique and monotonic across instances** —
two instances can never mint the same revision, so compare-and-swap is safe cluster-wide (Requirement
7.3). `compare_and_swap` forces `replace.key = expected.key` and runs:
```sql
UPDATE kv SET value = $1, revision = nextval('kv_rev_seq')::text, expires = $2
WHERE key = $3 AND revision = $4 AND (expires IS NULL OR expires > $5) RETURNING revision
```
No row returned (revision mismatch or expired row) ⇒ `Error::AlreadyExists`; otherwise it emits
`Event::Put(replace)` with the returned revision.

### TTL handling
Expiry is stored as **unix milliseconds** in a `BIGINT` (`now_ms`, `expiry_to_ms`, `ms_to_expiry`),
matching the SQLite adapter and the in-memory `SystemTime` semantics for sub-second precision.
Enforcement is twofold:
1. **Lazy on read** — `get` checks `now >= expires` ⇒ `NotFound`; `get_range` filters
   `(expires IS NULL OR expires > $3)`. `create` first runs
   `DELETE FROM kv WHERE key = $1 AND expires IS NOT NULL AND expires <= $2` to reclaim an expired
   key.
2. **Leader-elected periodic sweep** — `connect` spawns `sweep_loop`, ticking every `SWEEP_INTERVAL`
   (200 ms). Each tick it acquires a Postgres **session advisory lock** (`pg_try_advisory_lock`,
   `SWEEP_LOCK_ID`) on a pooled connection; only the instance that wins the lock that tick performs the
   expired-row `SELECT`/`DELETE` and broadcasts a `Delete` per key, then releases the lock. This makes
   the sweep single-writer across instances — a delete and its event are performed once, not per
   instance (Requirement 7.4) — and leadership auto-releases if the instance dies. Lazy expiry-on-read
   remains the correctness backstop, so a momentarily leaderless tick loses nothing. The `JoinHandle`
   is aborted on `close`/`Drop`.

### Method → SQL mapping
- `create` — clear-expired delete, then
  `INSERT INTO kv (...) VALUES ($1,$2,$3,$4) ON CONFLICT (key) DO NOTHING`; `rows_affected() == 0`
  (a live row already exists) ⇒ `Error::AlreadyExists`. Postgres `ON CONFLICT DO NOTHING` provides
  the atomic insert-if-absent rather than catching a unique violation.
- `put` — `INSERT ... ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = ...,
  expires = ...` (upsert).
- `get` — `SELECT value, revision, expires FROM kv WHERE key = $1` via `fetch_optional`; absent or
  expired ⇒ `NotFound`.
- `delete` — `DELETE FROM kv WHERE key = $1`; `rows_affected() == 0` ⇒ `NotFound`, else emit
  `Delete`.
- `delete_range` — `SELECT key`s in `[start, end)`, then `DELETE ... WHERE key >= $1 AND key < $2`,
  emitting one `Delete` per removed key.
- `get_range` — `SELECT ... WHERE key >= $1 AND key < $2 AND (expires IS NULL OR expires > $3)
  ORDER BY key`, appending `LIMIT {limit}` when `limit != 0`. Sorted ascending; expired rows
  excluded.

### Watch mechanism (cross-instance)
A single `broadcast::Sender<Event>` (capacity 1024) drives in-process watchers, and a dedicated
`LISTEN` connection makes the watch **cross-instance**. Every mutating method `.await`s `emit`, which
issues `SELECT pg_notify($1, $2)` on channel `pw_backend` (`NOTIFY_CHANNEL`) with payload `put:<key>`
or `del:<key>`, then `tx.send(event)` for the local fan-out. `connect` also spawns `listen_loop`: a
`PgListener` that `LISTEN`s on the channel and, for each notification from **any** instance, re-injects
the event into this instance's broadcast (`del:` → `Delete`; `put:` → re-read the row and emit `Put`,
or `Delete` if already gone). It reconnects with backoff if the connection drops. So a watcher on one
instance observes writes made through any other instance (Requirement 7.1-7.2). `PgWatcher` loops
`recv().await`, filtering by `event.key().starts_with(prefix)`; `Lagged` ⇒ skip, `Closed` ⇒ `None`.
Note: the originating instance receives `NOTIFY` for its own writes (already delivered locally); the
duplicate is benign as watchers act idempotently.

## Key Design Decisions & Rationale
- **`LISTEN`/`NOTIFY` cross-instance fan-out** — `pg_notify` is issued on every change and consumed by
  the `listen_loop` on every instance, so a change on one instance reaches every instance's watchers.
- **`ON CONFLICT DO NOTHING` + `rows_affected` for `create`** — Postgres' native atomic
  insert-if-absent; cleaner than parsing a unique-violation error and races-free for single-use
  token consumption.
- **Millisecond `BIGINT` expiry** — same rationale as SQLite: faithful sub-second TTLs that match
  the memory adapter; avoids timezone/`timestamptz` ambiguity by storing raw unix millis.
- **Sequence-based revision** — a shared Postgres `kv_rev_seq` gives globally-unique, monotonic
  revisions across instances, which is what makes compare-and-swap safe under multi-instance
  concurrency (a per-process counter would let two instances mint the same revision → lost updates).
- **CAS as a single conditional `UPDATE`** — the database enforces the revision match atomically,
  avoiding a read-modify-write round trip.
- **`max_connections(5)` pool** — modest fixed pool sized for the proxy's control-plane traffic.
- Same gate as the core crate: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
  `#![forbid(unsafe_code)]`; all `sqlx` errors funnel through `map_db` into `Error::Unavailable`.

## Dependencies
- **Internal:** `pw-errs` (`Error`/`Result`), `pw-backend` (`Backend`/`Watcher`/`Item`/`Event` and
  the conformance suite).
- **External:**
  - `sqlx` 0.8 with `default-features = false, features = ["runtime-tokio", "postgres"]` — pool,
    query execution, `pg_notify`, row decoding.
  - `tokio` — `broadcast` watch channel, `task::JoinHandle` + `time::interval` for the sweep.
  - `parking_lot` — `Mutex` guarding the sweep handle.
  - `async-trait` — async trait impls.

## Testing
`#[tokio::test] pg_backend_passes_conformance_when_available` is **gated on a live database**: it
reads `PATHWARD_TEST_PG_URL` (e.g.
`PATHWARD_TEST_PG_URL=postgres://localhost/pathwarden_test cargo test -p pw-backend-pg -- --ignored`).
The tests are explicitly ignored in the default job, so the default `cargo test` pass does not
require Postgres. When a
URL is present it connects, clears the table with `delete_range("", "\u{10ffff}")` to start from a
clean slate, then runs the full `pw_backend::backendtest::run_conformance` suite (CRUD, atomic
create, not-found, range queries, delete-range, CAS, ordered watch, TTL including the ~450 ms sweep
wait). The test module is `#[allow(clippy::unwrap_used)]`.

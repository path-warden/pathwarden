# pw-backend-pg — Design

## Purpose
`pw-backend-pg` is the PostgreSQL implementation of `pw_backend::Backend` (design.md §3.2, §14;
Requirement 18.3-4), for multi-instance production deployments. It mirrors the SQLite adapter's
semantics in the Postgres dialect (`$N` placeholders, `BYTEA`, `BIGINT` millisecond expiry,
`ON CONFLICT` upsert) over `sqlx`. Beyond the in-process broadcast that drives `Watcher` today, every
change also fires `pg_notify`, so the watch path can be made cross-instance by layering
`LISTEN`/`NOTIFY` on top. The adapter passes `pw_backend::backendtest::run_conformance`, gated behind
a live database via the `PG_TEST_URL` env var.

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
Revisions come from a process-local `AtomicU64` (`rev`, starts at 1) via
`fetch_add(1, Relaxed).to_string()`. `compare_and_swap` forces `replace.key = expected.key`, assigns
a fresh revision, then runs:
```sql
UPDATE kv SET value = $1, revision = $2, expires = $3
WHERE key = $4 AND revision = $5 AND (expires IS NULL OR expires > $6)
```
`rows_affected() == 0` (revision mismatch or expired row) ⇒ `Error::AlreadyExists`; otherwise it
emits `Event::Put(replace)`.

### TTL handling
Expiry is stored as **unix milliseconds** in a `BIGINT` (`now_ms`, `expiry_to_ms`, `ms_to_expiry`),
matching the SQLite adapter and the in-memory `SystemTime` semantics for sub-second precision.
Enforcement is twofold:
1. **Lazy on read** — `get` checks `now >= expires` ⇒ `NotFound`; `get_range` filters
   `(expires IS NULL OR expires > $3)`. `create` first runs
   `DELETE FROM kv WHERE key = $1 AND expires IS NOT NULL AND expires <= $2` to reclaim an expired
   key.
2. **Periodic sweep** — `connect` spawns `sweep_loop`, ticking every `SWEEP_INTERVAL` (200 ms),
   which `SELECT key`s expired rows, deletes them with
   `DELETE FROM kv WHERE expires IS NOT NULL AND expires <= $1`, and broadcasts a `Delete` per key.
   Tick-level DB errors are swallowed (`continue`). The `JoinHandle` is aborted on `close` and
   `Drop`.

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

### Watch mechanism
A single `broadcast::Sender<Event>` (capacity 1024) drives in-process watchers. Every mutating
method `.await`s `emit`, which is the one place that differs from SQLite: it **also** issues
`SELECT pg_notify($1, $2)` on channel `pw_backend` (`NOTIFY_CHANNEL`) with a payload of `put:<key>`
or `del:<key>` as a best-effort cross-instance signal, then `tx.send(event)` for the local fan-out.
`PgWatcher` loops `recv().await`, filtering by `event.key().starts_with(prefix)`; `Lagged` ⇒ skip,
`Closed` ⇒ `None`. The production multi-instance path is expected to consume the `pg_notify` channel
via `LISTEN`/`NOTIFY` and re-inject events; the current `Watcher` only observes the local broadcast.

## Key Design Decisions & Rationale
- **`pg_notify` emitted but not yet consumed** — the notify is issued on every change so the
  cross-instance watch path is a pure additive layer on top of the existing local broadcast; today's
  `Watcher` stays in-process, keeping behavior identical to SQLite/memory while leaving the hook in
  place.
- **`ON CONFLICT DO NOTHING` + `rows_affected` for `create`** — Postgres' native atomic
  insert-if-absent; cleaner than parsing a unique-violation error and races-free for single-use
  token consumption.
- **Millisecond `BIGINT` expiry** — same rationale as SQLite: faithful sub-second TTLs that match
  the memory adapter; avoids timezone/`timestamptz` ambiguity by storing raw unix millis.
- **Process-local atomic revision** — uniqueness and monotonicity within a process suffice for CAS;
  no need for a DB sequence.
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
reads `PG_TEST_URL` (e.g.
`PG_TEST_URL=postgres://localhost/pathwarden_test cargo test -p pw-backend-pg`) and, if unset,
prints a skip notice and returns — so the default `cargo test` pass does not require Postgres. When a
URL is present it connects, clears the table with `delete_range("", "\u{10ffff}")` to start from a
clean slate, then runs the full `pw_backend::backendtest::run_conformance` suite (CRUD, atomic
create, not-found, range queries, delete-range, CAS, ordered watch, TTL including the ~450 ms sweep
wait). The test module is `#[allow(clippy::unwrap_used)]`.

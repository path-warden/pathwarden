# pw-backend-pg — Design

## Purpose and API
PostgreSQL implementation of `pw_backend::Backend` for multi-instance deployments.
`PgBackend::connect(url)` initializes the schema and returns `Arc<PgBackend>`. The adapter implements
shared CRUD/CAS, atomic idempotent `conditional_batch`, positioned `subscribe_after`, and `close`.

## Durable state and commit ordering
`kv` stores values, opaque revisions, and optional Unix-millisecond expiry. A singleton
`backend_revision_gate` persists the backend generation, commit counter, change sequence, history
floor, and log-byte accounting. Operation receipts and exact serialized `backend_changes` records
are committed with the state mutation.

All writers acquire the transaction-held singleton row lock under serializable isolation. This
intentionally serializes writes so cursor order is commit order, including legacy single-key methods,
range deletion, and TTL maintenance. Revision allocation rolls back with a failed transaction;
independent processes cannot mint the same committed revision. A logical batch or large deletion
has one operation ID and commit revision, but each change has its own ordered cursor.

Transactions use an owned connection guard rather than SQLx's transaction wrapper. The guard arms
the connection before `BEGIN` is awaited and closes it if cancellation leaves the server-side
transaction state indeterminate; successful `COMMIT` or `ROLLBACK` disarms it for pool reuse.

Authority heartbeats read predicates and the committed cursor in one repeatable-read, read-only
MVCC snapshot. They do not acquire the exclusive mutation gate: an uncommitted writer must not
consume another replica's continuity deadline. Final admission still uses conditional mutation
checks; a heartbeat neither grants authority nor extends the three-second freshness bound.

Schema initialization takes an exclusive table lock on `backend_revision_gate` before acquiring
its row lock. Taking the row lock first would deadlock a concurrent writer that already holds a
relation lock while waiting for that row when initialization upgrades to an `ALTER TABLE` lock.

Conditions inspect one transaction point. Exact operation retries return durable receipts; changed
payloads under the same operation ID conflict. CAS checks a live row's expected revision. Changes
include exact prior physical revisions, including expired rows that are replaced or deleted. Expiry
is normalized to stored millisecond precision before returning or logging items.

## Atomic snapshot and bounded replay
`subscribe_after(prefix, None)` captures the prefix rows and tail cursor in one repeatable-read,
read-only MVCC snapshot. It subscribes to wakeups before reading; durable replay after that cursor
closes the snapshot/subscription gap even when a wakeup is lost. Like heartbeats and replay reads,
snapshot creation does not wait for the exclusive mutation gate or expose uncommitted rows.
`Some(cursor)` validates the backend generation and retention floor, then replays after the cursor.
Invalid or unavailable history requires reset with `None`; it never returns a silently incomplete
stream.

Replay pages are selected in SQL before allocating payloads, bounded by 1,024 records and 1 MiB of
encoded changes. Prefix watermarks advance only through examined history, never over an unreturned
matching record. Durable retention is 24 hours or 1 GiB, whichever is reached first; pruning and
floor/byte accounting update transactionally.

## Notifications and failure semantics
A dedicated listener subscribes to a generation-scoped PostgreSQL channel. Notifications contain
wakeups, not authoritative event payloads. Watchers always retrieve exact committed changes from
the durable log, never by rereading a later current row. Local broadcasts and periodic durable
polling complement `LISTEN`/`NOTIFY`; a committed mutation remains recoverable when its wakeup is lost.

Listener disconnect, malformed notification, local overflow, backend closure, generation change,
and unavailable history invalidate stream continuity. A watcher reports one terminal
`ContinuityLost`, then returns `None`. Reconnection does not silently bless an old subscription;
consumers reset their authority view before continuing.

## TTL and range deletion
Reads filter expired values immediately. The 200 ms sweep uses one fixed cutoff and drains bounded
metadata pages under the writer gate and a single transaction/revision. Selection and deletion are
atomic, so a renewed row cannot produce a phantom expiry event. Large `delete_range` calls use the
same bounded-page, one-logical-commit pattern. Oversized/corrupt physical metadata causes rollback,
not silent stalling or partial deletion. Sweep failures also signal `OrderingUncertain` to watchers.
Maintenance/listener tasks stop on close/drop.

## Dependencies and verification
Uses `sqlx` PostgreSQL transactions/listeners, Tokio tasks and broadcast wakeups, UUID generations,
serde encoding, and the shared `pw-backend`/`pw-errs` contracts. Unsafe code and unwrap/expect/panic
remain prohibited.

Real database tests are ignored by default and require `PATHWARD_TEST_PG_URL`. They cover shared
conformance, concurrent reconnect with queued writers, cross-handle delivery, independent-process
commit ordering, exclusive CAS, real listener disconnection, lost wakeups, malformed notifications,
terminal closure, retention/reopen, prefix paging, and large range/TTL changes with exact prior revisions. The oversized-row test verifies
rollback of an earlier valid page as well as the failing page. The internal `pg_commit_worker` is a
subprocess helper, not an independent acceptance test.

Run the live contracts with:

```sh
PATHWARD_TEST_PG_URL=postgres://localhost/pathwarden_test \
  cargo test -p pw-backend-pg --lib -- --ignored --test-threads=1 --skip pg_commit_worker
```

# pw-backend-sqlite — Design

## Purpose
SQLite implementation of `pw_backend::Backend` for embedded deployments. State, operation receipts,
commit revisions, and exact change records are durable. Independent handles to one database observe
the same history through polling; a local broadcast is only a wakeup optimization.

## Public API
`SqliteBackend::open(path)` opens or creates a file-backed database. `memory()` pins a private
in-memory database to one connection. Both return `Arc<SqliteBackend>` and implement the shared
CRUD/CAS, `conditional_batch`, `subscribe_after`, and `close` contracts.

## Transaction and revision model
- `kv` stores key, value, opaque revision, and optional Unix-millisecond expiry.
- `backend_revision_gate` persists the backend generation, commit counter, change sequence,
  retained-history floor, and encoded log-byte accounting.
- Operation receipts deduplicate exact batch retries across reopen. Reusing an operation ID with
  changed content conflicts rather than replaying a different mutation.
- `backend_changes` stores exact serialized `Change` payloads, their keys, sequence positions,
  encoded sizes, and commit times. Events are never reconstructed from later current rows.

Every mutation uses `BEGIN IMMEDIATE`. Conditions, prior physical revisions, state writes, log
records, and receipts commit together or roll back together. A batch has one commit revision, while
its individual changes have distinct ordered cursors. Persisted generation/counters prevent CAS
revision reuse after reopen. Legacy history lacking the current cursor schema starts a new generation
rather than claiming continuity it cannot prove.

File-backed stores use WAL on local storage so retained read snapshots do not block authority
commits. Only mutations reserve the writer lock with `BEGIN IMMEDIATE`. Authority watermarks and
snapshot-plus-cursor observations use consistent read transactions and do not wait for uncommitted
writers. WAL does not relax conditional checks, durable receipts, or the caller's continuity deadline.
Deployment storage must support SQLite's local shared-memory/WAL files; network filesystems are not supported.
Each backend queues mutations and TTL/history maintenance on one asynchronous writer gate before
borrowing a pool connection. Waiting local writers therefore cannot exhaust the pool needed by
committed authority reads. SQLite still arbitrates independent handles/processes; this gate does not
relax external lock errors, cancellation rollback, or observation deadlines.

`create`, `put`, and CAS use the batch seam. Expired rows are absent for live-state conditions, but
their physical revisions remain available for exact replacement/deletion records. SQL expiry values,
returned items, and logged values use the same millisecond precision.

Watermark observation time begins after acquiring the read transaction and before its first query
establishes the snapshot. Query latency therefore cannot extend the returned observation's freshness;
the caller's finite authority deadline still bounds acquisition and observation.

## Snapshot and replay
`subscribe_after(prefix, None)` obtains a prefix snapshot and its tail cursor inside one read
transaction. `Some(cursor)` validates generation and retained history, then replays strictly after
that cursor without requiring a snapshot. Foreign, future, or truncated positions return
`HistoryUnavailable`; callers reset with `None`.
Snapshot prefixes use indexed half-open key intervals, including Unicode scalar boundaries and
unbounded empty/maximal prefixes, rather than scanning unrelated keys with `substr`.

Replay selection is bounded in SQL before payload materialization: at most 1,024 records and 1 MiB
of encoded changes. Prefix filtering emits watermarks for examined excluded activity without jumping
over an unreturned matching record. The durable retention policy is 24 hours or 1 GiB, whichever
limit is reached first; pruning and floor/accounting updates are transactional.
Byte-floor calculation streams records in sequence order and stops as soon as the excess bytes are
covered. It does not sort a cumulative sum across the retained log on every over-cap mutation or
authority observation. The same transaction still binds the floor to its byte accounting.

`SqliteWatcher` combines local wakeups with durable polling, so missing notifications and independent
handles do not lose committed changes. Overflow, closure, and history/poll failures produce one
terminal `ContinuityLost`, then `None`. A reset snapshot is required before authority is current again.

## Expiry and large ranges
Reads filter expired rows immediately. The 200 ms sweeper uses a fixed cutoff and drains bounded
metadata pages under one transaction and one operation/revision. `delete_range` uses the same
bounded-page, single-logical-commit pattern. Size checks precede metadata materialization and each
encoded change is checked before insertion. An oversized physical row causes rollback instead of a
silent stalled sweep or partial deletion. Maintenance failures are surfaced to watchers as loss.
An expiry-only `(expires, key)` index and matching candidate order keep an empty sweep from scanning
non-expiring audit and operation rows. Both candidate selection and the remaining-row check seek this
index; bounded metadata and atomic expiry publication are unchanged.
`close`/`Drop` abort maintenance and notify watchers.

## Dependencies and verification
Uses `sqlx`, `futures`, `tokio`, `parking_lot`, `async-trait`, UUID generation, and serde change encoding, behind
the shared `pw-backend`/`pw-errs` contracts. Unsafe code and unwrap/expect/panic remain prohibited.

Inline tests cover shared conformance, receipts across reopen, prefix snapshots, terminal closure,
cross-handle polling, overflow/reset, age and byte retention, prefix paging, aggregate replay bounds,
large range/TTL revisions with prior-row identities, Unicode prefix boundaries, retained-reader
snapshot isolation with concurrent authority writes, observations during an uncommitted writer,
committed observations under a queued write burst, and oversized mutation rollback. Tests use
private in-memory databases or isolated temporary files; no external database service is required.

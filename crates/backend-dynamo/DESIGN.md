# pw-backend-dynamo — Design

## Purpose
`pw-backend-dynamo` is the DynamoDB implementation of `pw_backend::Backend` (design.md §3.2, §14;
Requirement 18.3-4), for serverless / AWS-native deployments. State lives in one DynamoDB table
keyed by a slash-separated partition key. Conditional writes give the atomic `create` and
`compare_and_swap` semantics; `Scan` with a key-range filter implements the range queries. Like the
other adapters it drives `Watcher` from an in-process broadcast, with DynamoDB Streams the intended
cross-instance layer on top. The crate is **excluded from the workspace build** because the AWS SDK
is heavy and its conformance suite needs a live DynamoDB.

## Public API

```rust
pub struct DynamoBackend { /* aws Client, table name, broadcast tx, rev counter */ }

impl DynamoBackend {
    // table must already exist with `pk` as the partition key
    pub fn new(client: Client, table: impl Into<String>) -> Arc<Self>;
}

#[async_trait]
impl Backend for DynamoBackend { /* create, put, get, delete, delete_range,
                                    get_range, compare_and_swap, watch, close */ }
```

`new` takes a caller-constructed `aws_sdk_dynamodb::Client` and a table name; it does **not** create
the table. The watcher type is the private `DynamoWatcher` returned as `Box<dyn Watcher>`. Note
there is no TTL sweep task — the `_sweep` field is present but always `None`.

## Architecture & Implementation

### Item / attribute layout
One table; each `Item` maps to one row of attributes (`item_attrs`):
- `pk` — `S` (String), the slash-separated key, the table's partition key.
- `value` — `B` (Binary `Blob`).
- `revision` — `S` (String).
- `expires` — `N` (Number, unix milliseconds), present only when the item has a TTL.

`parse_item` reverses this: missing/wrong-typed `value` ⇒ `Error::Internal`; absent `revision`
defaults to empty; absent `expires` ⇒ no TTL.

### Revision / CAS semantics
Revisions come from a process-local `AtomicU64` (`rev`, starts at 1) via
`fetch_add(1, Relaxed).to_string()`. `compare_and_swap` forces `replace.key = expected.key`, assigns
a fresh revision, and issues a conditional `put_item`:
```
ConditionExpression: revision = :expected AND (attribute_not_exists(expires) OR expires > :now)
```
A `ConditionalCheckFailedException` (revision mismatch or the row already expired) maps to
`Error::AlreadyExists`; other service errors map through `dberr` to `Error::Unavailable`. On success
it emits `Event::Put(replace)`.

### TTL handling
Expiry is **unix milliseconds** (`now_ms`, `expiry_to_ms`, `ms_to_expiry`), consistent with the SQL
adapters and the in-memory `SystemTime` semantics. Enforcement is **lazy only** (no sweep task):
- `get` parses the row and returns `NotFound` when `item.is_expired(SystemTime::now())`.
- `get_range`'s scan filter excludes expired rows with
  `(attribute_not_exists(expires) OR expires > :now)`.
- `create`'s condition `attribute_not_exists(pk) OR expires <= :now` lets a fresh insert reclaim a
  key whose existing row has already expired.

Because there is no in-process sweep, expired keys do **not** generate `Delete` watch events here;
a production deployment would rely on DynamoDB's native TTL plus Streams for reclamation and
expiry notifications. (Note: DynamoDB's native TTL is second-granularity and best-effort, whereas
this adapter's millisecond `expires` is enforced application-side on read.)

### Method → DynamoDB op mapping
- `create` — `PutItem` with `ConditionExpression: attribute_not_exists(pk) OR expires <= :now` and
  `:now` bound; condition failure ⇒ `Error::AlreadyExists`.
- `put` — unconditional `PutItem` (upsert).
- `get` — `GetItem` by `pk`; absent or expired ⇒ `NotFound`.
- `delete` — `DeleteItem` by `pk` with `ReturnValue::AllOld`; if `attributes` is `None` (nothing was
  there) ⇒ `NotFound`, else emit `Delete`.
- `delete_range` — calls `get_range(start, end, 0)` then `DeleteItem`s each returned key (delete
  errors ignored), emitting a `Delete` per key.
- `get_range` — `Scan` with
  `FilterExpression: pk >= :start AND pk < :end AND (attribute_not_exists(expires) OR expires > :now)`,
  binding `:start`/`:end`/`:now`. Results are collected, then **sorted in the client by `pk`**
  ascending, and truncated to `limit` when `limit != 0`.
- `compare_and_swap` — conditional `PutItem` (see above).

### Watch mechanism
A single `broadcast::Sender<Event>` (capacity 1024) created in `new`. Mutating methods call `emit`
(`tx.send`, errors ignored when there are no subscribers). `DynamoWatcher` loops `recv().await`,
keeping events whose key `starts_with` the prefix; `Lagged` ⇒ skip, `Closed` ⇒ `None`. This is
in-process only and therefore single-instance; cross-instance fan-out is left to DynamoDB Streams.
`close` is a no-op (returns `Ok(())`).

## Key Design Decisions & Rationale
- **Workspace exclusion** — the root `Cargo.toml` `exclude = ["crates/backend-dynamo"]` keeps the
  multi-megabyte AWS SDK (`aws-sdk-dynamodb`, `aws-smithy-types`) out of the default workspace build
  and CI; the crate is built explicitly with
  `cargo build --manifest-path crates/backend-dynamo/Cargo.toml`. It also pins its own
  `edition = "2021"`, `rust-version = "1.96"`, and dependency versions rather than inheriting from
  the workspace.
- **Conditional writes for atomicity** — `create` and `compare_and_swap` push their preconditions
  into a single `PutItem` `ConditionExpression`, so DynamoDB enforces insert-if-absent and
  revision-match atomically without read-modify-write; a `ConditionalCheckFailedException` cleanly
  becomes `Error::AlreadyExists`.
- **`Scan` + client-side sort/limit for ranges** — DynamoDB has no native ordered range over the
  partition key, so range queries `Scan` with a key-range filter and the adapter sorts and truncates
  in memory to satisfy the `Backend` contract (sorted ascending, honor `limit`). This trades cost
  for a uniform interface; the table is a control-plane store, not a hot path.
- **Lazy-only TTL (no sweep)** — application-side `expires` is checked on every read and reclaimed
  on the next `create`; durable expiry/notification is delegated to DynamoDB-native TTL + Streams
  rather than a polling task, which would be wasteful against a remote service.
- **`new` does not provision the table** — table lifecycle (creation, the `pk` key schema, native
  TTL config, Streams) is an infrastructure concern owned outside the adapter.
- **Millisecond expiry** — matches SQLite/Postgres/memory so TTL behavior is identical across
  adapters under the shared conformance suite.
- Same gate as the core crate: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
  `#![forbid(unsafe_code)]`; service errors funnel through `dberr` into `Error::Unavailable`.

## Dependencies
- **Internal:** `pw-errs` (`Error`/`Result`), `pw-backend` (`Backend`/`Watcher`/`Item`/`Event` and
  the conformance suite).
- **External:**
  - `aws-sdk-dynamodb` 1 — the `Client`, `PutItem`/`GetItem`/`DeleteItem`/`Scan` ops,
    `AttributeValue`, `ReturnValue`, conditional-check error detection.
  - `aws-smithy-types` 1 — `Blob` for the binary `value` attribute.
  - `tokio` (`features = ["full"]`) — `broadcast` watch channel.
  - `parking_lot` — `Mutex` for the (unused) `_sweep` slot.
  - `async-trait` — async trait impls.

## Testing
There is no compiled `#[test]` in the crate source; conformance is run manually against a live
DynamoDB (DynamoDB-Local or AWS), wiring up a `Client` and table per the `DYNAMO_TEST_*` env
described in the module docs and invoking `pw_backend::backendtest::run_conformance`. Because the
crate is workspace-excluded, this never runs in the default `cargo test` pass; it must be built and
exercised via the explicit `--manifest-path` invocation. The shared suite still applies (CRUD,
atomic create, not-found, range queries, delete-range, CAS, ordered watch, TTL); the TTL sweep
portion exercises lazy expiry here since there is no background sweep emitting `Delete` events.

# pw-inventory — Design

## Purpose
A resource registry with TTL-based presence and real-time watch. Relays register the resources they
front (nodes, apps, kube clusters) with a TTL and heartbeat at roughly half the TTL; on disconnect the
record expires gracefully and the resource disappears from listings. Presence is backed by the
key-value backend so it survives auth-service restarts.

## Public API
- `pub struct Resource { pub kind: String, pub name: String, pub labels: BTreeMap<String, String>,
  pub addr: String, pub spec: serde_json::Value }` (`Serialize`/`Deserialize`; `labels`, `addr`, `spec`
  default). `kind` is a string such as `node`, `app`, `kube_cluster`; `spec` is free-form per-kind JSON
  (e.g. app `tcp_ports`, `public_addr`).
  - `Resource::new(kind: impl Into<String>, name: impl Into<String>) -> Self` (empty labels/addr,
    `spec = Null`).
- `pub trait Registry: Send + Sync` (`#[async_trait]`):
  - `async fn register(&self, resource: Resource, ttl: Duration) -> Result<()>`
  - `async fn deregister(&self, kind: &str, name: &str) -> Result<()>`
  - `async fn list(&self, kind: &str) -> Result<Vec<Resource>>`
  - `async fn subscribe_after(&self, kind: &str, cursor: Option<ChangeCursor>) -> Result<PositionedWatch>`
- `pub struct BackendRegistry` with `pub fn new(backend: Arc<dyn Backend>) -> Self`.

## Architecture & Implementation
Keys live under `const RES_PREFIX = "/resources/"`. Key helpers:
- `kind_prefix(kind)` → `"/resources/{kind}/default/"` (a `default` namespace segment).
- `resource_key(kind, name)` → `"/resources/{kind}/default/{name}"`.
- `kind_prefix_end(kind)` → `"/resources/{kind}/default0"`. `'0'` is the ASCII char immediately after
  `'/'`, giving a tight half-open upper bound for a range scan over exactly one kind's prefix.

`BackendRegistry::register`: JSON-encode the resource and `backend.put` an `Item` at
`resource_key(kind, name)` built `.with_expiry(SystemTime::now() + ttl)`. Re-registering the same
`(kind, name)` overwrites the record and refreshes its expiry — this is the heartbeat mechanism. The
TTL is owned by the backend, which sweeps expired items, so a relay that stops heartbeating (e.g.
disconnects) has its presence removed automatically once the TTL lapses.

`deregister`: `backend.delete(resource_key(kind, name))`, treating `NotFound` as success (idempotent);
other errors propagate. This is the explicit graceful-shutdown path.

`list`: `backend.get_range(kind_prefix(kind), kind_prefix_end(kind), 0)` (limit `0` = unbounded), then
JSON-decode each item into `Resource`. A decode failure aborts the whole list with `Error::internal`.
Because the range is bounded by the `default0` sentinel, listing one kind never bleeds into another.

`subscribe_after`: delegates to `backend.subscribe_after(kind_prefix(kind), cursor)`. With `None`,
the returned snapshot and tail position are atomic. With a cursor, the stream replays exact committed
`WatchEvent::Change` records; excluded keys advance watermarks. Continuity loss terminates the stream
and requires a fresh snapshot rather than treating an incomplete routing view as current.

## Key Design Decisions & Rationale
- **TTL presence with heartbeat-by-re-register**: liveness needs no separate health protocol — a fresh
  `register` both updates the record and resets its expiry. A dead relay simply stops refreshing and
  ages out, so listings reflect only live resources. (Heartbeat cadence — half the TTL — is the
  caller's responsibility, giving a margin against jitter and brief outages.)
- **Backend-owned TTL and persistence**: presence survives auth restarts and is swept centrally, so the
  registry holds no in-memory state.
- **Range scoped by an ASCII sentinel (`default0`)**: a correct, allocation-cheap upper bound that
  keeps each kind's listing isolated.
- **Strict decode (fail the list on bad data)** vs. silently dropping: surfaces corruption rather than
  hiding resources.
- **Idempotent `deregister`**: shutdown and retries never error on an already-absent record.
- **`#![forbid(unsafe_code)]`, `deny(unwrap/expect/panic)`**.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`, `internal`; matches `NotFound`), `pw-backend` (`Backend`,
  `Item`, `Item::with_expiry`, `Watcher`, range scan via `get_range`).
- External: `async-trait` (the trait), `serde` + `serde_json` (encode/decode `Resource`, including the
  free-form `spec: serde_json::Value`). Dev: `tokio`.

## Testing
Inline tests over `MemoryBackend`: register two nodes and list them (with `addr` preserved);
`list` is scoped by kind (registering a node and an app, each kind lists exactly its own, unknown kinds
list empty); `deregister` removes a resource and is idempotent for a missing one; TTL expiry removes
presence (register with a 50ms TTL, sleep past it, confirm the listing is empty); `subscribe_after`
returns an empty reset snapshot followed by registration as `WatchEvent::Change` carrying `Event::Put`.

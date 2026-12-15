# pw-audit — Design

## Purpose
`pw-audit` is the durable evidence and release-authorization layer over one transactional
`pw_backend::Backend`. An audit operation has an immutable logical identity (`operation_id` +
`phase`) and an immutable event identity (`event_id`, a canonical lowercase UUID). Durable
preparation elects the first event candidate for that operation; retries recover that identity
instead of creating a second event. A changed payload under an existing operation identity is a
conflict.

The crate also exposes `BufferLog` as a bounded diagnostic ring and `MetricsLog` as a decorator for
a durable `Log`. `BufferLog` is deliberately not a durable workflow log and does not implement the
`Log` trait.

## Public API

**`AuditEvent`** (`Serialize`/`Deserialize`, `Clone`, `PartialEq`/`Eq`):
- `event_id: String`, `operation_id: String`, `phase: String`, `kind: String` (wire key `type`),
  `time: SystemTime`, `fields: BTreeMap<String, String>`,
  `committed_revision: Option<String>`.
- `AuditEvent::new(kind: impl Into<String>) -> Self` creates a canonical UUID and uses it for the
  initial `operation_id` and `event_id`; phase starts as `"emit"`.
- `for_operation(self, operation_id: impl Into<String>, phase: impl Into<String>) -> Self` binds the
  logical operation without deriving or replacing the candidate event UUID.
- `with`, `at_revision`, `release_ref() -> ReleaseRef`, and `cursor() -> String` are available.
  `cursor` is an opaque ascending-time pagination cursor, not a capability or write key.

**`ReleaseRef`**: `{ operation_id: String, phase: String }`.

**`AuditReceipt`**: `{ event_id, operation_id, phase, committed_revision, audit_revision,
scope_hash }`; a receipt describes durable committed evidence.

**`AuditIntent`**: `{ event: AuditEvent, checks: Vec<Condition>, expires: Option<SystemTime> }`.
`AuditIntent::new(event, checks, expires)` and `release_ref()` are provided. Intent checks bind
state revisions/authority; intent expiry guards the release.

**`trait Log: Send + Sync`** (`#[async_trait]`):
```rust
async fn emit(&self, event: AuditEvent) -> Result<AuditReceipt>;
async fn stage(&self, intent: AuditIntent, batch: Batch) -> Result<BatchReceipt>;
async fn accept(&self, release: &ReleaseRef) -> Result<AuditReceipt>;
async fn commit(&self, intent: AuditIntent, batch: Batch) -> Result<AuditReceipt>;
async fn check_release(&self, release: &ReleaseRef) -> Result<AuditReceipt>;
async fn verify_committed_state(&self, release: &ReleaseRef, revision: &str, scope_hash: &str) -> Result<()>;
fn is_bound_to(&self, backend: &dyn Backend) -> bool;
async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>>;
```
`emit` records durable observation only; it is not release authorization. `commit` atomically
publishes an intent's event with its state batch. `stage` commits pending state and leaves no
success event or release authority. `accept` publishes the staged event only when staged bindings,
checks, revisions, and expiry still hold. `check_release` verifies that accepted, non-observation
evidence is still live and returns its receipt.
`verify_committed_state` verifies an existing state's revision and digest against its accepted
atomic commit. The switch's expiry guard must be live at commit, not for the lifetime of the
state it published. This proof does not authorize a new release or replace its live checks.

**`BackendLog`**: `BackendLog::new(backend: Arc<dyn Backend>) -> Self`; durable `Log`
implementation. **`MetricsLog`**: `MetricsLog::new(inner: Arc<dyn Log>, metrics:
Arc<pw_metrics::Metrics>) -> Self`; delegates all durable operations and increments counters only
after successful `emit`/`commit` for `cert.issued`, `auth.failure`, and `pathway.created`.

**`BufferLog`**: `BufferLog::new(cap: usize) -> Self`, plus inherent async
`emit(&self, event: AuditEvent) -> Result<()>` and `search(&self, kind: Option<String>, limit:
usize) -> Result<Vec<AuditEvent>>`. It cannot stage, accept, commit, check releases, or prove
backend binding.

## Durable architecture
`BackendLog` stores prepared intents, release markers/guards, event bodies, and bounded index
pointers in the same backend. `commit` uses immutable operation identity and an append-if-absent
event primary key. The first durable preparation fixes the event candidate, timestamp, and
fingerprint. The fingerprint includes the semantic intent, checks, expiry, and batch fingerprint;
it excludes the candidate UUID and time, so a fresh same-operation retry can recover the original
receipt. Reusing the operation identity with changed payload conflicts (`AlreadyExists`).

The stored release deadline is rounded down to the shared SQL millisecond TTL precision before
preparation, on every backend. This prevents a legitimate durable guard from differing from its
immutable intent after a SQL round trip and never extends authority. The request fingerprint
retains the original expiry precision: changing even a sub-millisecond request deadline still
conflicts with the accepted operation.

State mutations cannot write audit-owned keys. Atomic commits add the intent checks and publication
checks, including staged intent/marker/guard revisions and absent event/index keys. Staged flows
write pending state first; `accept` binds the event's committed revision to the staged state and
checks every `Put`/`Delete` binding before publishing. Release markers and expiry guards prevent
replacement, extension, or use after expiry. The event primary key and index conditions prevent
duplicate append; an accepted retry returns the original receipt. `scope_hash`, when present, is
the digest of the exact authorized request scope and is returned in the receipt.

`search_range(from: u64, to: u64, after: Option<&str>, limit: usize)` provides ascending-time
bounded pagination. `search` uses recent or kind indexes. Both cap pages at 1024 events and 1 MiB
of encoded/response data; `limit == 0` means at most those bounds, not unbounded output. Index
pointers are read before event bodies and identity/size mismatches fail closed. Event fields reject
secret material and unstructured payloads; serialized audit records are capped at 1 MiB.
Byte counters such as `size_bytes` or `bytes_read` are accepted as unsigned 64-bit numeric
metadata; raw byte payloads and secret-named fields remain rejected.

## BufferLog limitations
`BufferLog` is an in-memory diagnostic ring with `cap.clamp(1, 1024)`. It validates and bounds each
event, then stores it behind a synchronous short-lived mutex. When full, it removes enough oldest
entries to reserve space for a synthetic `audit.buffer_overflow` event and the newest event; with
capacity one, only the overflow marker is retained for that full insertion. It does not persist,
provide release authorization, or implement `Log`; its `search` is an oldest-first filtered read
with the same bounded page-limit rule (`limit == 0` means at most 1024 entries).

## Adverse-failure matrix

| Failure | Durable result |
|---|---|
| Concurrent first commits | One immutable operation/event identity wins; retries recover its receipt. |
| Same operation, changed semantic payload | `AlreadyExists`; original evidence/state is not overwritten. |
| State revision/authority changed before commit or accept | Conditional commit/accept fails; no success release is published. |
| Staged state replaced or deleted before accept | Accept fails closed; pending intent remains recoverable, with no success event. |
| Release guard expires or is replaced | `check_release`/accept fails; expiry cannot be extended by a retry. |
| Caller loses a commit response | Reissuing the same intent/batch recovers the durable receipt. |
| Observation passed to `check_release` | Denied: observations are not workflow capabilities. |
| Audit event/index exceeds bounds or mismatches | Operation fails rather than reading unbounded/corrupt data. |

## Testing
Tests cover event round trips and validation, bounded BufferLog diagnostics, metrics delegation,
staged pending state followed by acceptance, replaced staged/authority state denial, expiry and
release checks, concurrent durable commits, lost-response recovery, changed-payload conflicts, and
bounded indexed search on memory and PostgreSQL backends. A SQLite regression covers release and
retry with sub-millisecond expiry while preserving exact immutable request identity.

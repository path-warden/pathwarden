# pw-locks — Design

## Purpose
Immediate access revocation for a principal (a user or node name). An operator creates a lock; every
auth decision calls `check`, which fails closed: a present, active lock denies access, and a store
outage denies rather than silently allowing. A watch interface lets callers kill live sessions the
moment a lock appears.

## Public API
- `pub struct Lock { pub target: String, pub reason: String, pub expires_at: Option<SystemTime> }`
  (`Serialize`/`Deserialize`; `reason` and `expires_at` default).
  - `Lock::new(target: impl Into<String>, reason: impl Into<String>) -> Self` (no expiry).
  - private `is_active(&self, now: SystemTime) -> bool` (active unless `expires_at` is in the past).
- `pub trait LockStore: Send + Sync` (`#[async_trait]`):
  - `async fn check(&self, principal: &str) -> Result<()>` — `Ok` if unlocked, `AccessDenied` if an
    active lock exists, `Unavailable` if the store errors.
  - `async fn create(&self, lock: Lock) -> Result<()>`
  - `async fn delete(&self, target: &str) -> Result<()>`
  - `async fn subscribe_after(&self, principal: &str, cursor: Option<ChangeCursor>) -> Result<PositionedWatch>`
  - `async fn list(&self) -> Result<Vec<Lock>>` — all currently-active locks
    (specs/admin-console-completion; Requirement 9), used by the admin console to enumerate
    revocations.
- `pub struct BackendLockStore` with `pub fn new(backend: Arc<dyn Backend>) -> Self`.

## Architecture & Implementation
Locks are stored in the key-value backend under `const LOCK_PREFIX = "/locks/"`; `lock_key(target)`
produces `"/locks/{target}"`, one lock per principal.

`BackendLockStore::check`:
- `backend.get(lock_key(principal))`:
  - `Ok(item)` → JSON-decode into `Lock` (decode failure → `Error::internal`). If
    `lock.is_active(now)`, return `Error::access_denied("locked")`; otherwise (expired) `Ok(())`.
  - `Err(NotFound)` → `Ok(())` (no lock = allowed).
  - any **other** `Err` → `Error::unavailable("lock store unavailable: ...")`. This is the fail-closed
    rule: a store outage is never read as "unlocked".

`create`: serialize the lock to JSON, build an `Item` at `lock_key(target)`, and **mirror the lock's
`expires_at` onto the backend item's `expires`** so the backend TTL-sweeps stale locks. Then
`backend.put`. (Note: persisting the lock is all this crate does; the auth service additionally calls
`websession::revoke_all` so browser sessions die synchronously — orchestrated at that layer to avoid a
crate cycle.)

`delete`: `backend.delete(lock_key(target))`, treating `NotFound` as success (idempotent); other errors
propagate.

`subscribe_after`: delegates to `backend.subscribe_after(lock_key(principal), cursor)`. A reset
atomically positions the lock snapshot and tail. Callers inspect exact committed changes and must
invalidate admission/cancel protected sessions on setup failure or terminal continuity loss; an
incomplete stream never proves that a principal is unlocked.

`list`: range-scans every key under `LOCK_PREFIX` (`lock_range` computes the half-open `[start, end)`
covering all lock keys), JSON-decodes each item into a `Lock` (decode failure → `Error::internal`),
and **filters out expired locks** with `is_active(now)` so the caller sees only locks still in effect.
The admin console uses this to enumerate active revocations.

Active vs. expired: `is_active` treats a lock with no `expires_at` as permanently active; with an
`expires_at` it is active only while `now < expires_at`. Expiry is enforced both by the backend TTL
(item is swept) and defensively by `check` re-evaluating `is_active` on read, so a not-yet-swept
expired record still reads as unlocked.

## Key Design Decisions & Rationale
- **Fail-closed `check`**: the central security property. Only two outcomes allow access — an explicit
  `NotFound` or a decoded-but-expired lock. Every other failure mode (network error, backend down,
  decode error→internal) denies. A backend outage must not become a revocation bypass.
- **`AccessDenied` (403) vs. `Unavailable` (503)**: distinguishing an intentional lock from
  infrastructure failure lets the caller surface the right status while both still deny access.
- **Backend TTL mirrored from `expires_at`**: time-boxed locks clean themselves up without a sweeper in
  this crate, and `check` still honors expiry if the record lingers.
- **Watch-based revocation**: creating a lock is observable in real time, enabling synchronous teardown
  of in-flight sessions rather than waiting for the next `check`.
- **`#![forbid(unsafe_code)]`, `deny(unwrap/expect/panic)`**: the revocation path must never panic.

## Dependencies
- Internal: `pw-errs` (`Error`, `Result`, `access_denied`, `unavailable`, `internal`; matches
  `NotFound`), `pw-backend` (`Backend`, `Item`, `ChangeCursor`, `PositionedWatch`).
- External: `async-trait` (the trait), `serde` + `serde_json` (encode/decode `Lock`). Dev: `tokio`.

## Testing
Inline tests over `MemoryBackend`: an unlocked principal passes; a locked principal is denied with
`AccessDenied`; deleting a lock restores access; an expired lock reads as inactive (put directly to
avoid the backend TTL sweep, then asserted `Ok`); `subscribe_after` observes a lock creation as a
`WatchEvent::Change` carrying `Event::Put` after the atomic reset snapshot.
`list_returns_active_locks` confirms `list` enumerates both created locks and drops a target after it
is deleted. A `FailingBackend` whose every operation returns `Unavailable` proves `check` fails closed
with a 503 (`Error::Unavailable`) rather than allowing access.

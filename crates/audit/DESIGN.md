# pw-audit — Design

## Purpose
`pw-audit` provides pathwarden's structured audit log: a trait defining the emit/search contract and
an in-memory, bounded ring-buffer implementation. When the buffer fills, the oldest event is dropped
and a synthetic `audit.buffer_overflow` event is recorded so a downstream reader can detect that a gap
occurred rather than silently losing events. (design.md §3.8; Requirement 21.1-2.)

It also provides `MetricsLog`, a `Log` decorator that increments `pw_metrics::Metrics` counters as a
side effect of emission (specs/admin-web-ui; Requirement 12.1). Because the audit log already records
the relevant events at exactly the right call sites, wrapping it instruments the cumulative counters
the admin console surfaces with zero handler churn.

## Public API
**`mod events`** — well-known event-type string constants: `SESSION_START`, `SESSION_END`,
`APP_SESSION_START`, `APP_SESSION_END`, `CERT_ISSUED`, `ACCESS_DENIED`, `AUTH_FAILURE`,
`BOT_JOIN_FAILURE`, `CA_ROTATION`, `LOCK_CREATED`, `LOCK_DELETED`, `TUNNEL_RECONNECT`,
`BUFFER_OVERFLOW` (`"audit.buffer_overflow"`). Pathways lifecycle and access events (specs/pathways;
Requirement 13): `PATHWAY_CREATED` (`"pathway.created"`), `PATHWAY_READY` (`"pathway.ready"`),
`PATHWAY_ACCESSED` (`"pathway.accessed"`), `PATHWAY_TERMINATED` (`"pathway.terminated"`),
`PATHWAY_DENIED` (`"pathway.denied"`), `PATHWAY_FAILED` (`"pathway.failed"`).

**`struct AuditEvent`** — `Serialize/Deserialize`, `Clone`, `PartialEq/Eq`:
- `kind: String` (serialized as `"type"` via `#[serde(rename = "type")]`)
- `time: SystemTime`
- `fields: BTreeMap<String, String>` (`#[serde(default)]`)
- `AuditEvent::new(kind: impl Into<String>) -> Self` — sets `time` to `SystemTime::now()`, empty
  fields.
- `AuditEvent::with(self, key: impl Into<String>, value: impl Into<String>) -> Self` — builder that
  inserts one field and returns `self`.

**`trait Log: Send + Sync`** (`#[async_trait]`):
- `async fn emit(&self, event: AuditEvent) -> Result<()>`
- `async fn search(&self, kind: Option<String>, limit: usize) -> Result<Vec<AuditEvent>>` — up to
  `limit` recent events, optionally filtered by `kind`.

**`struct BufferLog`** — in-memory bounded implementation:
- `BufferLog::new(cap: usize) -> Self` (capacity floored to at least 1).
- implements `Log`.

**`struct MetricsLog`** — a `Log` decorator over an inner `Arc<dyn Log>` plus an
`Arc<pw_metrics::Metrics>`:
- `MetricsLog::new(inner: Arc<dyn Log>, metrics: Arc<pw_metrics::Metrics>) -> Self`.
- implements `Log`: `emit` bumps the matching metrics counter for `cert.issued`, `auth.failure`, and
  `pathway.created` events, then delegates to `inner.emit`; `search` delegates straight to `inner`.

## Architecture & Implementation
- **State.** `BufferLog` holds `cap: usize` and `events: Mutex<VecDeque<AuditEvent>>` (a
  `parking_lot::Mutex`, not async — locks are held only for the brief queue operations). `new` floors
  `cap` to `max(1)` and pre-allocates the `VecDeque` to that capacity.
- **`emit`.** Acquires the lock. If the queue is at capacity, it pops the oldest event from the front,
  then decides whether to record an overflow marker: it inspects the current `back()` and, only if the
  most recent event is **not** already a `BUFFER_OVERFLOW`, makes room (popping front again if still
  full) and pushes a single `BUFFER_OVERFLOW` marker. This collapses a run of consecutive drops into
  one marker per overflow "episode" rather than one per dropped event. Finally the new `event` is
  pushed to the back.
- **`search`.** Acquires the lock, iterates front-to-back (oldest-first), filters by `kind` when
  `Some`, and `take`s `limit` items — where `limit == 0` is treated as unbounded (`usize::MAX`).
  Returns cloned events.
- **Concurrency.** All access is guarded by a single `parking_lot::Mutex`; the trait is async
  (`#[async_trait]`) for interface uniformity, but the lock is synchronous and short-lived. `Log` is
  `Send + Sync` so it can be shared across tasks behind an `Arc`.
- **Encoding.** `AuditEvent` serializes `kind` under the JSON key `"type"`; `fields` defaults to empty
  on deserialization. Lint posture: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
  `#![forbid(unsafe_code)]`.
- **`MetricsLog` decorator.** `emit` matches `event.kind` against three well-known strings —
  `CERT_ISSUED` → `incr_cert_issued()`, `AUTH_FAILURE` → `incr_auth_failure()`, `PATHWAY_CREATED` →
  `incr_pathway_created()` — bumping the `pw_metrics::Metrics` counter as a pure side effect, then
  forwards the (unmodified) event to the inner `Log`. Any other kind bumps nothing. `search` is a
  straight pass-through to the inner log; the decorator is purely about counting on the emit path.
  Composing it around the cluster's real `Log` instruments the three counter sites without touching
  the cert-issuance, auth, or Pathways-creation handlers — they already emit these audit events.

## Key Design Decisions & Rationale
- **Bounded ring buffer with overflow marker.** A fixed cap bounds memory; dropping the oldest event
  on overflow keeps the most recent (most relevant) audit trail. The synthetic `BUFFER_OVERFLOW`
  event makes data loss *observable* — a reader can detect gaps instead of being silently misled
  (Requirement 21.1-2).
- **One marker per overflow episode.** Checking whether `back()` is already a `BUFFER_OVERFLOW` avoids
  spamming the buffer with markers when many events are dropped in a row, while still signaling that
  loss occurred.
- **`cap.max(1)`** guarantees the buffer can always hold at least one event, so `new(0)` is safe and
  never produces a degenerate zero-capacity queue.
- **`limit == 0` means "all".** A convenient sentinel so callers can request the full buffer without a
  separate API.
- **Trait-based contract (`Log`).** Decoupling the interface from `BufferLog` lets services depend on
  the abstraction and allows a future durable/streaming backend to be swapped in. `MetricsLog` is the
  first concrete payoff: a decorator over `Arc<dyn Log>` that adds metrics counting without modifying
  `BufferLog` or any handler.
- **Instrument via the audit path, not the handlers.** The three console counters (certs issued, auth
  failures, Pathways created) correspond exactly to audit events already emitted at the right places.
  Counting in a `Log` decorator rather than sprinkling `metrics.incr_*()` calls across the cert, auth,
  and Pathways handlers keeps those handlers unchanged and guarantees the counter and the audit trail
  can never drift apart — they are bumped from the same emission.
- **`parking_lot::Mutex` over async lock.** Critical sections are tiny (push/pop on a `VecDeque`), so a
  fast synchronous mutex avoids async-lock overhead and contention complexity.

## Dependencies
- Internal: `pw-errs` (for `Result`), `pw-metrics` (`Metrics` counters bumped by `MetricsLog`).
- External:
  - `async-trait` — async methods on the `Log` trait.
  - `parking_lot` — fast synchronous `Mutex` guarding the event queue.
  - `serde` + `serde_json` — `AuditEvent` (de)serialization.
  - `tokio` (dev-dependency) — async test runtime.

## Testing
The `#[cfg(test)]` module (using `#[tokio::test]`) covers:
- `emit_and_search_roundtrip` — emit one event with a field, search by `kind`, confirm field value.
- `search_filters_by_kind` — filtering by a specific `kind` vs. `None` (all) returns correct counts.
- `overflow_drops_oldest_and_records_marker` — with `cap = 2`, emitting a third event drops the oldest
  ("a"), records a `BUFFER_OVERFLOW` marker, and retains the newest ("c").
- `metrics_log_counts_by_event_kind_and_delegates` — `MetricsLog` over a `BufferLog` + a real
  `Metrics`: emitting two `cert.issued`, one `auth.failure`, one `pathway.created`, and one unrelated
  `lock.created` bumps `certs_issued()`/`auth_failures()`/`pathways_created()` to `2`/`1`/`1` (the
  unrelated event bumps nothing), and all five events still reach the inner log.

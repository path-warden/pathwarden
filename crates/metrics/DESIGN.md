# pw-metrics — Design

## Purpose
`pw-metrics` provides pathwarden's lightweight cluster metrics for the admin console and the debug
`/metrics` endpoint (specs/admin-web-ui; Requirement 12). It is split into two complementary halves:
a small set of **atomic cumulative counters** for events that happen over time (certificates issued,
auth failures, Pathways created), and an on-demand **snapshot** whose **gauges** are derived from the
live structures (relay pool, host registry, Pathway store) at read time. The crate is deliberately
dependency-light — `serde` + `async-trait` only — and depends on no other pathwarden crate, so it
stays leaf-level and fast to compile. Callers extract the primitives ([`HostUtil`], status/backend
strings, relay-kind strings, counts) from their own live structures and hand them to
[`MetricsSnapshot::assemble`]; the metrics crate never reaches into `pw-tunnel` or the Pathways
crates.

## Public API
Cumulative counters:
- `pub struct Metrics` — `Debug + Default`, holding three private `AtomicU64`s.
  - `pub fn new() -> Self`
  - `pub fn incr_cert_issued(&self)` / `pub fn incr_auth_failure(&self)` /
    `pub fn incr_pathway_created(&self)` — `fetch_add(1, Relaxed)` on the respective counter.
  - `pub fn certs_issued(&self) -> u64` / `pub fn auth_failures(&self) -> u64` /
    `pub fn pathways_created(&self) -> u64` — `load(Relaxed)`.

Snapshot inputs (primitives extracted from live structures):
- `pub struct HostUtil { pub in_use: u32, pub capacity: u32 }` — per-host utilization. `Copy`. A
  `capacity` of `0` means the host advertises **unbounded** capacity and contributes `0` to the
  total.
- `pub struct PathwayMetric { pub status: String, pub backend: String }` — one live Pathway's metric
  dimensions.

Snapshot and rendering:
- `pub struct MetricsSnapshot` — `Serialize/Deserialize`, `Clone`, `PartialEq/Eq`. Fields:
  `relays_connected: usize`, `hosts_connected: usize`, `host_capacity_in_use: u32`,
  `host_capacity_total: u32`, `pathways_by_status: BTreeMap<String, usize>`,
  `pathways_by_backend: BTreeMap<String, usize>`, `relays_by_kind: BTreeMap<String, usize>`,
  `connectors_configured: usize`, `auth_certs_issued: u64`, `auth_failures: u64`,
  `pathways_created: u64`.
  - `pub fn assemble(m: &Metrics, relay_kinds: &[String], hosts: &[HostUtil], pathways: &[PathwayMetric], connectors_configured: usize) -> Self`
  - `pub fn to_prometheus(&self) -> String`

Source trait:
- `#[async_trait] pub trait MetricsSource: Send + Sync { async fn snapshot(&self) -> pw_errs::Result<MetricsSnapshot>; }`

## Architecture & Implementation
- **Counters.** `Metrics` is three `AtomicU64`s incremented with `Relaxed` ordering — they are
  monotonic event tallies, not synchronization points, so the cheapest ordering is sufficient. The
  struct is `Default`/`new`-constructed to zero and shared across services behind an `Arc`.
- **Snapshot assembly (`assemble`).** A pure aggregation over the supplied slices:
  - `host_capacity_in_use` and `host_capacity_total` are the sums of `in_use` and `capacity` across
    `hosts`; an unbounded host (`capacity == 0`) adds to in-use but contributes `0` to the total.
  - `pathways_by_status` / `pathways_by_backend` are `BTreeMap` tallies built by iterating `pathways`
    once and bumping both maps per entry.
  - `relays_by_kind` is a `BTreeMap` tally over `relay_kinds`; `relays_connected` is simply
    `relay_kinds.len()` and `hosts_connected` is `hosts.len()`.
  - The three `u64` counter values are read off the supplied `&Metrics`.
  Using `BTreeMap` makes the breakdowns deterministically ordered (stable JSON and stable Prometheus
  output).
- **Prometheus rendering (`to_prometheus`).** Emits text-exposition format v0.0.4. Two local closures
  (`gauge`, `counter`) write the `# HELP` / `# TYPE` / value triplet for the scalar series. The
  scalars are emitted as `gauge` metrics: `pathwarden_relays_connected`, `_hosts_connected`,
  `_host_capacity_in_use`, `_host_capacity_total`, `_connectors_configured`. The three maps are
  emitted as labelled gauge families — `pathwarden_pathways{status="…"}`,
  `pathwarden_pathways_backend{backend="…"}`, `pathwarden_relays{kind="…"}` — one HELP/TYPE header
  followed by a line per map entry. Finally the three cumulative tallies are emitted as `counter`
  metrics: `pathwarden_auth_certs_issued`, `_auth_failures`, `_pathways_created`.
- **`MetricsSource` trait.** A single async method yielding a current snapshot. The debug service uses
  it to serve `/metrics` and the admin console uses it to serve `/admin/v1/metrics`, so both surfaces
  share one source of truth and can never drift.
- **Lint posture.** `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used,
  clippy::panic)]`.

## Data / Control Flow
There are two distinct write/read paths that meet only inside a `MetricsSnapshot`:

1. **Counters (event-driven, mirrored into atomics).** The increments are *not* called directly at
   business-logic sites. Instead the `pw-audit` `MetricsLog` decorator wraps the audit `Log`: on
   `emit`, it matches the event kind and bumps the matching counter before delegating to the inner
   log — `CERT_ISSUED → incr_cert_issued`, `AUTH_FAILURE → incr_auth_failure`,
   `PATHWAY_CREATED → incr_pathway_created`, everything else passes through untouched. Because every
   such event already flows through audit, the counters are kept current as a side-effect of audit
   emission, with no extra instrumentation scattered across services.

2. **Gauges (derived on read).** The relay/host/Pathway/connector numbers are **not** mirrored into
   atomics. They are computed in `assemble` from primitives the caller pulls out of the same live
   structures that back the enumeration endpoints, at the moment the snapshot is taken. This guarantees
   the console's gauge values are consistent with what the list endpoints would report for the same
   instant (Requirement 12.3) — there is no separately-maintained mirror that could lag or double-count.

## Key Design Decisions & Rationale
- **Gauges derived on read, not mirrored into atomics.** Mirroring live counts into atomics would
  introduce a second source of truth that can drift from the enumeration endpoints (missed
  decrements, races on connect/disconnect). Deriving them from the live structures at read time keeps
  the numbers consistent by construction. Counters, which are inherently cumulative and have no
  "current size", are the only things that *are* atomics.
- **Counters incremented via the audit decorator.** Routing increments through `MetricsLog` means the
  counter logic lives in one place keyed off well-known audit event constants, instead of being
  duplicated at every emission site — and it cannot diverge from what is actually audited.
- **`capacity == 0` means unbounded.** Treating zero as "no advertised limit" lets a host opt out of
  the capacity-total accounting cleanly while still reporting its in-use slots, without a separate
  sentinel field.
- **`BTreeMap` breakdowns.** Deterministic ordering yields stable JSON and Prometheus output, which is
  friendlier to diffing, caching, and test assertions than a hash-ordered map.
- **Deliberately dependency-light (serde + async-trait + pw-errs only).** Keeping the crate leaf-level —
  with no dependency on `pw-tunnel` or the Pathways crates — avoids compile-time coupling and a
  dependency cycle; callers adapt their own types into the small `HostUtil` / `PathwayMetric` /
  string primitives.
- **One `MetricsSource` for two endpoints.** Sharing the trait between the debug `/metrics` exposition
  and the admin `/admin/v1/metrics` JSON guarantees both report identical numbers when the
  authoritative snapshot succeeds; `pw_errs::Result` preserves storage failures instead of exposing
  fabricated zero gauges.

## Dependencies
- Internal: none (intentionally leaf-level). The counter-increment wiring lives in `pw-audit`'s
  `MetricsLog`, which depends on this crate — not the other way around.
- External: `serde` (derive on `MetricsSnapshot`), `async-trait` (the `MetricsSource` trait),
  `pw-errs` (fallible snapshot result).
- Dev: `tokio` (async test runtime).

## Testing
Inline `#[cfg(test)]` unit tests cover:
- `counters_increment` — each `incr_*` advances only its own counter; reads start at zero.
- `assemble_derives_gauges_consistently` — relay-kind and Pathway status/backend tallies, host
  counts, capacity sums (including an unbounded host contributing `0` to the total), connector count,
  and counter passthrough are all derived correctly from the input primitives.
- `empty_snapshot_has_zero_gauges` — an all-empty assemble yields zeroed scalars and empty breakdown
  maps.
- `prometheus_text_includes_metrics` — the rendered text contains the expected scalar line, the
  labelled `pathways{status="ready"}`, `pathways_backend{backend="mock"}`, and `relays{kind="…"}`
  families, and a `# TYPE … counter` header for a cumulative metric.

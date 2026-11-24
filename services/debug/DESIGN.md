# debug — Design

## Purpose
The debug service exposes operational endpoints for health, metrics, and runtime log-level control.
It is bound to localhost and built as an `axum::Router` over a shared `DebugState` so it is
unit-testable and embeddable. Other services register health checks into it; the aggregate result
drives readiness/liveness probes.

## Public API / Endpoints
Defined in `src/lib.rs`; the router is built by `router(state)` and served via `serve()` (plain
`axum::serve` with graceful shutdown, bound to a localhost `listen_addr`).

- `GET /healthz` — runs every registered `HealthCheck` and aggregates the results. Returns
  `200 OK` with `{"status":"ok"}` when all pass, or `503 SERVICE_UNAVAILABLE` with
  `{"status":"unhealthy","reasons":[…]}` (each reason `"<check name>: <reason>"`) when any fails.
- `GET /metrics` — Prometheus exposition (`text/plain; version=0.0.4`). Always exports the
  `pathwarden_up 1` liveness gauge; when a metrics source has been attached via `set_metrics`, the
  live snapshot's Prometheus exposition is appended after that gauge, so `/metrics` and the admin
  console's `/admin/v1/metrics` serve the same numbers from one source (specs/admin-web-ui;
  Requirement 12.2). With no source attached the body is just the `pathwarden_up` gauge.
- `PUT /log-level` — sets the runtime log level from the request body. Accepts `trace|debug|info|
  warn|error` → `200 OK`; anything else → `400 BAD_REQUEST`. (The contract is the 200/400; a real
  deployment wires the accepted value into a `tracing` reload handle.)

### `HealthCheck` trait & `DebugState`
```rust
#[async_trait]
pub trait HealthCheck: Send + Sync {
    fn name(&self) -> &str;
    async fn check(&self) -> Result<(), String>; // Ok = healthy; Err(reason) = unhealthy
}
```
`DebugState` holds `checks: Vec<Box<dyn HealthCheck>>` and an optional
`metrics: Option<Arc<dyn pw_metrics::MetricsSource>>`. Construct with `new()`/`default()`, add checks
with `register(Box<dyn HealthCheck>)`, and optionally attach a live metrics source with
`set_metrics(Arc<dyn pw_metrics::MetricsSource>)` before wrapping in an `Arc` for the router. When set,
`/metrics` serves that source's snapshot; otherwise it falls back to the minimal `pathwarden_up` body.

## Architecture & Implementation
The service is a small `axum` router with three routes and no business logic beyond aggregation. The
`healthz` handler iterates `state.checks`, calling each `check().await`; it collects `"name: reason"`
strings for any failures. Empty failure list → 200/`ok`; otherwise → 503 with the reasons array — a
clear, machine-readable health contract. The `/metrics` handler always emits the `pathwarden_up`
liveness gauge when no source is configured. When `metrics` is `Some`, it appends
`source.snapshot().await` rendered as Prometheus text after the liveness gauge. A snapshot error
returns its canonical HTTP error status and no fabricated metrics body. `set_log_level` validates
the body against the allowed level set and returns 200/400. `serve()` binds the (localhost) address
and serves until the supplied shutdown future resolves, mapping bind/serve failures to
`pw_errs::Error`.

## Key Design Decisions & Rationale
- **Localhost-bound.** Health, metrics, and log-level are operational surfaces not meant for external
  exposure; binding to localhost keeps them off the public listener and avoids needing auth on them.
- **All-checks-must-pass health.** Any single failing dependency flips the endpoint to 503 with
  explicit reasons, giving orchestrators a clear unhealthy signal and operators actionable detail.
- **Pluggable `HealthCheck` trait.** Each service contributes its own checks without the debug
  service knowing their internals, mirroring the supervisor's decoupling philosophy.
- **Validated runtime log level.** Restricting input to known levels prevents misconfiguration; the
  200/400 contract is the stable interface even though the live reload is deployment-specific.
- **One metrics source, two surfaces.** Rather than duplicate collection, an optional
  `MetricsSource` is injected and its successful snapshot is appended to the liveness gauge, so the
  localhost `/metrics` endpoint and the admin console's `/admin/v1/metrics` expose the same live
  numbers. Snapshot failures return an error status instead of fabricated gauges; when no source is
  wired, `/metrics` still answers with liveness only.

## Dependencies
Internal: `pw-errs` (error type for `serve`), `pw-metrics` (the optional `MetricsSource` whose
snapshot `/metrics` appends).
External: `axum` 0.7 (router/handlers), `http` (status codes), `serde_json` (JSON bodies),
`async-trait` (the `HealthCheck` trait), `tokio` (listener/runtime). Dev: `tower` (`oneshot` tests).

## Testing
Tests in `src/lib.rs` use `Healthy` and `Unhealthy` fake checks and drive the router via
`tower::ServiceExt::oneshot`. Coverage: `/healthz` is 200 with no checks, 200 with a passing check,
and 503 when any check fails; `/metrics` serves 200; `PUT /log-level` returns 200 for a valid level
and 400 for an invalid one. `metrics_includes_snapshot_when_source_set` attaches a `StubMetrics`
source via `set_metrics` and asserts `/metrics` carries both the `pathwarden_up 1` gauge and the
appended snapshot series (e.g. `pathwarden_relays_connected 4`).

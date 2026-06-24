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
- `GET /metrics` — Prometheus exposition (`text/plain; version=0.0.4`). The built-in body exports
  `pathwarden_up 1`; real per-service metrics are registered by the services themselves.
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
`DebugState` holds `checks: Vec<Box<dyn HealthCheck>>`. Construct with `new()`/`default()` and add
checks with `register(Box<dyn HealthCheck>)` before wrapping in an `Arc` for the router.

## Architecture & Implementation
The service is a small `axum` router with three routes and no business logic beyond aggregation. The
`healthz` handler iterates `state.checks`, calling each `check().await`; it collects `"name: reason"`
strings for any failures. Empty failure list → 200/`ok`; otherwise → 503 with the reasons array — a
straightforward all-must-pass health aggregation suitable for a load-balancer or k8s probe. `metrics`
returns a static minimal Prometheus body. `set_log_level` validates the body against the allowed
level set and returns 200/400. `serve()` binds the (localhost) address and serves until the supplied
shutdown future resolves, mapping bind/serve failures to `pw_errs::Error`.

## Key Design Decisions & Rationale
- **Localhost-bound.** Health, metrics, and log-level are operational surfaces not meant for external
  exposure; binding to localhost keeps them off the public listener and avoids needing auth on them.
- **All-checks-must-pass health.** Any single failing dependency flips the endpoint to 503 with
  explicit reasons, giving orchestrators a clear unhealthy signal and operators actionable detail.
- **Pluggable `HealthCheck` trait.** Each service contributes its own checks without the debug
  service knowing their internals, mirroring the supervisor's decoupling philosophy.
- **Validated runtime log level.** Restricting input to known levels prevents misconfiguration; the
  200/400 contract is the stable interface even though the live reload is deployment-specific.

## Dependencies
Internal: `pw-errs` (error type for `serve`).
External: `axum` 0.7 (router/handlers), `http` (status codes), `serde_json` (JSON bodies),
`async-trait` (the `HealthCheck` trait), `tokio` (listener/runtime). Dev: `tower` (`oneshot` tests).

## Testing
Tests in `src/lib.rs` use `Healthy` and `Unhealthy` fake checks and drive the router via
`tower::ServiceExt::oneshot`. Coverage: `/healthz` is 200 with no checks, 200 with a passing check,
and 503 when any check fails; `/metrics` serves 200; `PUT /log-level` returns 200 for a valid level
and 400 for an invalid one.

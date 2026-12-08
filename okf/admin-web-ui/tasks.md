---
type: "API Reference"
title: "Implementation Plan — Admin Web UI"
description: "Tasks are ordered to land additive, independentlytestable backend primitives first (all inert until the console is mounted), then the JSON API, then the proxy ingress refactor and "
resource: "admin-web-ui/tasks.md"
tags:
  - "admin"
  - "web"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan — Admin Web UI

> [!summary]
> - References: Requirement 15.2, 16.1 - [x] 1.1 Write failing config test asserting the flag parses and defaults to false - [x] 1.2 Add the field and a ProxyConfig::adminuienabled accessor; clippy...

Tasks are ordered to land additive, independently-testable backend primitives
first (all inert until the console is mounted), then the JSON API, then the
proxy ingress refactor and the Svelte frontend. Every change follows the
workspace cadence: write failing tests first (RED), implement minimally (GREEN),
then run `cargo clippy` clean. No `unwrap`/`expect`/`panic`; all errors via
`Result`. The whole console is gated behind `proxy.admin_ui_enabled` (default
off) so nothing affects existing behavior until wired up.

- [x] 1. Config flag + foundations for gating the console
  - Add `admin_ui_enabled: bool` (`#[serde(default)]`) to `ProxyConfig` and a
    matching env override path; keep `deny_unknown_fields` green.
  - References: Requirement 15.2, 16.1
  - [x] 1.1 Write failing config test asserting the flag parses and defaults to false
  - [x] 1.2 Add the field and a `ProxyConfig::admin_ui_enabled` accessor; clippy clean

- [x] 2. Relay enumeration in `crates/tunnel`
  - Extend `RelayPool` to record `connected_at` and expose a snapshot list,
    without changing existing `register`/`open`/`len`/`contains` behavior.
  - References: Requirement 3.1, 3.3, 3.4, 16.2
  - [x] 2.1 Write failing tests: `list()` returns ids with `RelayKind` derived from key prefix, `connected_at` set on register, and removed relays absent
  - [x] 2.2 Add `RelayInfo`, `RelayKind`, change the map value to carry `connected_at`, implement `list()`; ensure no handle/secret is exposed; clippy clean

- [x] 3. Host enumeration in `crates/pathways-remote`
  - Add `HostRegistry::list()` returning `HostInfo` (host_id, caps, labels,
    capacity, in_use) sourced from the existing entries and `AtomicU32`.
  - References: Requirement 4.1, 4.3, 16.2
  - [x] 3.1 Write failing tests: `list()` reflects in_use/capacity and omits disconnected hosts
  - [x] 3.2 Implement `HostInfo` + `list()`; no handle/credential exposed; clippy clean

- [x] 4. Admin-scoped Pathways operations in `services/pathways`
  - Add `Orchestrator::list_all()` (prefix scan without owner filter) and
    `admin_terminate(id)` reusing the existing teardown path and audit emit.
  - References: Requirement 5.2, 5.4, 5.6
  - [x] 4.1 Write failing tests: `list_all` returns Pathways across multiple owners; `admin_terminate` drives teardown toward Terminating/Terminated and emits `pathway.terminated`
  - [x] 4.2 Implement both methods over the existing `PathwayStore`; clippy clean

- [x] 5. Dynamic role store in `crates/rbac` (high risk — preserve decision semantics)
  - Extract the current allow/deny evaluation into a shared free function;
    introduce `RoleStore`, `StoredRole`, `RoleOrigin`, a `BackendRoleStore`
    (KV prefix `/roles/`), and a `DynamicChecker` over an `ArcSwap` snapshot.
  - References: Requirement 7.1, 7.2, 8.1, 8.2, 8.3, 8.4
  - [x] 5.1 Refactor: extract `decide_access(...)` (+ default trait methods, object-safe trait) and prove `RoleChecker` still passes all existing tests (parity, no behavior change)
  - [x] 5.2 Write failing tests for `DynamicChecker`: identical decisions to `RoleChecker` over existing fixtures; snapshot refresh after `put`/`delete` changes the next decision
  - [x] 5.3 Implement `RoleStore` trait, `StoredRole`/`RoleOrigin`, `DynamicChecker` with `ArcSwap` cache (builtins ∪ config ∪ store); clippy clean
  - [x] 5.4 Write failing tests for `BackendRoleStore`: CRUD round-trips; reject shadowing a builtin/config name; reject duplicate name; reject malformed kind/action/selector with no write
  - [x] 5.5 Implement `BackendRoleStore` over `pw_backend::Backend` with validation; clippy clean

- [x] 6. Runtime config handle in `crates/config` (high risk — start minimal)
  - Add `ConfigHandle` (`ArcSwap<Root>` + overlay store), a runtime-mutable
    allowlist, and pending-restart staging; reuse the strict loader for
    validation; merge the overlay on load.
  - References: Requirement 10.1, 10.2, 11.1, 11.2, 11.3, 11.4
  - [x] 6.1 Write failing tests: a runtime-mutable patch (pathways.*) applies live and is visible via `snapshot()`; a non-mutable patch validates, persists to overlay, returns `StagedPendingRestart`, and is merged on the next load; an invalid patch is rejected with no write
  - [x] 6.2 Implement `ConfigHandle`, `ConfigPatch`, `ApplyOutcome`, the mutable allowlist, redaction of secret fields, and overlay merge in the loader (added `Serialize` to config structs); clippy clean
  - [x] 6.3 Wire the Pathways orchestrator to read its effective limits from `ConfigHandle::snapshot()` (the first live-mutable consumer, optional handle); test a live limit change takes effect; clippy clean

- [x] 7. Lightweight metrics in `crates/metrics` (new crate)
  - Atomic counters for issuance/failure + an on-demand `MetricsSnapshot` whose
    gauges derive from `RelayPool::list`, `HostRegistry::list`, and the Pathways
    store, guaranteeing consistency with the enumeration endpoints.
  - References: Requirement 2.1, 12.1, 12.2, 12.3
  - [x] 7.1 Write failing tests: counters increment; snapshot gauges equal the enumeration results; `pathways_by_status` buckets correctly
  - [x] 7.2 Implement `Metrics` + `MetricsSnapshot` + a `MetricsSource` trait the debug service can read; clippy clean
  - [x] 7.3 Increment counters via a `MetricsLog` audit decorator (cert-issued / auth-failure / pathway-created sites, zero handler churn); extend debug `/metrics` to format the same source as Prometheus exposition; clippy clean

- [x] 8. `services/webadmin` crate scaffold + state + auth middleware
  - New crate exposing `router(Arc<AdminState>)`; `AdminState` holds the shared
    handles; session + admin-role + CSRF middleware.
  - References: Requirement 1.1, 1.3, 1.4, 1.5, 16.1, 16.3
  - [x] 8.1 Create the crate with lints (`forbid(unsafe_code)`, deny unwrap/expect/panic), define `AdminState`, and a central `IntoResponse` error type (`AdminError`) mapping to 400/401/403/404/409/503/500
  - [x] 8.2 Middleware tests: 401 (no/invalid session), 403 (non-admin), 403 (CSRF mismatch on mutating method), 200 (admin) — using a mock `SessionManager`
  - [x] 8.3 Implement the `from_fn_with_state` middleware (resolve cookie→session→`Caller` via `SessionManager`, lock-aware via session validate, CSRF double-submit, require `admin`, inject `Caller`); clippy clean
  - [x] 8.4 Implement `GET /admin/v1/session` (whoami) and `POST /admin/v1/logout` (revoke session, audited); tests; clippy clean

- [x] 9. Read endpoints — live cluster state
  - Implement the read projections, all admin-gated, all secret-free.
  - References: Requirement 2.1, 2.3, 3.2, 4.2, 5.1, 5.3, 6.1, 6.2
  - [x] 9.1 Handler tests (mock `AdminState`) for overview/relays/hosts/pathways/connectors including empty states and secret redaction
  - [x] 9.2 Implement `GET /admin/v1/overview` (counts + auth/proxy health) and `GET /admin/v1/relays`, `/hosts`; clippy clean
  - [x] 9.3 Implement `GET /admin/v1/pathways`, `/pathways/:id` (admin-scoped via `list_all`) with the `PathwayDto`; clippy clean
  - [x] 9.4 Implement `GET /admin/v1/connectors` with `ConnectorInfo` (test asserts no `secret` in output); clippy clean

- [x] 10. Read endpoints — roles, users/groups, config, metrics, audit
  - References: Requirement 7.1, 7.2, 9.1, 10.1, 10.2, 12.2, 13.1, 13.3
  - [x] 10.1 Tests for roles/config/metrics/audit read handlers (origin flags, redaction, mutability map)
  - [x] 10.2 Implement `GET /admin/v1/roles`, `/roles/:name` (origin + editable flags); clippy clean
  - [x] 10.3 Implement `GET /admin/v1/users`, `/groups` (read-only projection over the SCIM KV stores; mutations remain on existing `/scim/v2` endpoints); clippy clean
  - [x] 10.4 Implement `GET /admin/v1/config` (redacted effective config + mutability + pending list) and `GET /admin/v1/metrics` (snapshot JSON via shared `build_snapshot`); clippy clean
  - [x] 10.5 Implement `GET /admin/v1/audit` wrapping the existing search (kind/limit; `audit.buffer_overflow` surfaces as a normal event row); clippy clean

- [x] 11. Mutation endpoints — roles, config, pathways, locks
  - All admin-gated, CSRF-protected, audited, atomic (no partial writes).
  - References: Requirement 5.4, 8.2, 8.3, 8.4, 8.5, 11.1, 11.3, 11.4, 14.1, 14.2, 14.3
  - [x] 11.1 Tests for each mutation: success path, validation 400 with no write, 409 on immutable/duplicate role, audit-event emission, CSRF rejection
  - [x] 11.2 Implement `POST/PUT/DELETE /admin/v1/roles` over `RoleStore` (reject builtin/config edits → 409/400; duplicate create → 409); clippy clean
  - [x] 11.3 Implement `PUT /admin/v1/config` (apply live vs. `StagedPendingRestart`, audited with path+outcome, redacted view); clippy clean
  - [x] 11.4 Implement `DELETE /admin/v1/pathways/:id` via `admin_terminate` (audited); clippy clean
  - [x] 11.5 Implement `POST/DELETE /admin/v1/locks` as audited wrappers over the lock store (user/group mutation stays on existing SCIM endpoints per the should-have scope); clippy clean

- [x] 12. Proxy ingress: bridge admin console into `serve_web` (medium risk)
  - Keep the bespoke login/OIDC responder for `/web/*`; route `/admin/v1/*` and
    `/web/admin/*` into the axum console app (passed in as `Option<Router>`),
    reading the request body and bridging via `tower::oneshot`. Decision: bridge
    rather than a full hyper rewrite — preserves the existing `Connection: close`
    single-request semantics the proxy tests rely on, lower risk, same outcome.
  - References: Requirement 1.1, 15.1, 15.4, 16.5
  - [x] 12.1 Existing `web.rs` login/OIDC/404 tests kept green (updated to the new `serve_web` arity); behavior unchanged
  - [x] 12.2 Bridge console paths into the axum router over the TLS stream (`bridge_console` + body read); tests assert routing + that non-console paths still use the bespoke handler; clippy clean
  - [x] 12.3 Security-headers middleware (CSP `default-src 'self'; frame-ancestors 'none'`, `nosniff`, `X-Frame-Options: DENY`) lives in webadmin `console_app`; the proxy `serve`/`ProxySvc` gain an `Option<Router>` console threaded from `admin_ui_enabled` (assembled in Task 15); clippy clean

- [x] 13. Embed and serve the SPA shell (rust-embed)
  - Embed `services/webadmin/ui/dist`, serve assets with correct content types,
    SPA-fallback to `index.html`, and 404 unknown `/admin/v1` paths.
  - References: Requirement 15.1, 15.2, 15.3, 15.4
  - [x] 13.1 Tests: `Assets` contains `index.html`; asset fetch returns correct content type; unknown client route falls back to `index.html`
  - [x] 13.2 Add the `rust-embed` `Assets` struct + axum fallback `console_router` (extension→content-type, hashed-asset immutable cache, `index.html` no-cache); clippy clean

- [x] 14. Svelte frontend
  - Build the SPA views against the `/admin/v1` API; committed as the embedded `dist/`.
  - References: Requirement 1.3, 2.1, 2.2, 2.3, 3.2, 4.2, 5.1, 6.1, 7.1, 7.2, 8.1, 9.1, 10.1, 11.2, 13.1, 14.1
  - [x] 14.1 API client sends the CSRF header + session cookie; session guard routes 401→`/web/login` and renders 403 as "insufficient privileges"; 5s dashboard poll
  - [x] 14.2 Dashboard + live views (relays, hosts, Pathways with terminate, connectors) with empty/error states
  - [x] 14.3 Roles view + create/edit/delete forms (immutable roles read-only); users/groups read view
  - [x] 14.4 Config view (effective redacted + runtime-mutable edit + pending-restart) and audit view
  - [x] 14.5 Svelte source tree (`ui/src`: `App.svelte`, `api.js`, `main.js`) + Vite config as the maintained form
  - [x] 14.6 Committed `ui/dist` (framework-free vanilla-JS build embedded by rust-embed, so `cargo build` needs no Node)

- [x] 15. Wire `AdminState` in `bins/pathward-server` and end-to-end security tests
  - Assemble the shared handles once and inject them; verify the cross-cutting
    security guarantees.
  - References: Requirement 1.1, 1.5, 16.1, 16.2, 16.4
  - [x] 15.1 Assemble `AdminState` in `main.rs` behind `PATHWARD_PROXY_ADMIN_UI_ENABLED` (web_sessions, BackendRoleStore + DynamicChecker, RelayPool, HostRegistry, Orchestrator, ConfigHandle, Metrics, MetricsLog-wrapped audit, Backend, locks); pass `console_app` into the proxy `ProxySvc`; register `AdminMetricsSource` with the debug service
  - [x] 15.2 Integration tests: every `/admin/v1` route rejects a non-admin session (403) and an unauthenticated request (401)
  - [x] 15.3 Integration tests: no endpoint response contains known secret markers (join token redacted); every mutation produces an audit event tagged with the actor; workspace `cargo test` (367 pass), `cargo clippy --workspace --all-targets`, and `scripts/check-no-panic.sh` all clean
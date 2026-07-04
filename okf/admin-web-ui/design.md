---
type: "API Reference"
title: "Design Document — Admin Web UI"
description: "The Admin Web UI is a Teleportstyle singlepage console for cluster administrators, delivered inside the existing pathwardserver binary with no separate web server. It surfaces live"
resource: "admin-web-ui/design.md"
tags:
  - "admin"
  - "web"
  - "design"
  - "document"
  - "overview"
  - "goals"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document — Admin Web UI

> [!summary]
> It surfaces live cluster state (relays, host agents, Pathways VMs, SSO connectors), lets admins view/create/edit permissions (roles) and users/groups, exposes auth/proxy configuration for inspection...

## Overview

The Admin Web UI is a Teleport-style single-page console for cluster
administrators, delivered **inside the existing `pathward-server` binary** with
no separate web server. It surfaces live cluster state (relays, host agents,
Pathways VMs, SSO connectors), lets admins view/create/edit permissions (roles)
and users/groups, exposes auth/proxy configuration for inspection and a defined
runtime-mutable subset for modification, and provides read access to the audit
log plus lock controls.

The feature has two halves:

1. **Frontend** — a Svelte SPA compiled to static vanilla JS, embedded into the
   binary at compile time with **rust-embed**, served over the existing proxy
   public TLS ingress.
2. **Backend** — a new `services/webadmin` Axum crate exposing a JSON admin API
   under `/admin/v1/*`, plus the **supporting backend capabilities the API
   needs but that do not exist today**: relay enumeration, host enumeration,
   admin-scoped Pathways listing, a persistent editable role store, a runtime
   config handle, and live metrics.

The guiding constraint surfaced during analysis: **roughly half of this work is
new backend surface, not frontend.** The design treats each gap explicitly and
flags the two highest-risk items (runtime config mutation, dynamic role store)
where they appear.

### Design goals

- One self-contained binary; browser reaches the console at the proxy public
  address, exactly like Teleport serves its UI on the proxy.
- Server-side `admin`-role enforcement on every endpoint; the SPA is never the
  security boundary.
- Additive: reuse existing stores, traits, and endpoints (SCIM, audit, locks,
  web sessions, OIDC) rather than duplicating them.
- No new heavyweight dependencies; honor the workspace bans
  (`#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic`, explicit `Result`).

### Non-goals (per approved requirements)

End-user self-service portal, editing built-in/config-derived roles, durable
audit persistence, mutating config fields outside the runtime-mutable subset
beyond staging them pending-restart, multi-cluster administration.

---

## Architecture

### Where the console runs

All pathwarden services run as one process under the `pathward-server`
supervisor. The browser's only public entry point is the **proxy TLS ingress**
(443). The auth service listens on an internal address and owns most of the
queryable data (orchestrator, audit log, session manager, backend KV store).
The proxy owns the live relay/host connection state.

Because the admin API spans both services' state, the shared handles are
assembled **once in `bins/pathward-server/src/main.rs`** and injected into a
single `AdminState`. The console (SPA + `/admin/v1` API) is served on the proxy
public ingress so the browser can reach it over the existing TLS endpoint.

```mermaid
graph TD
  subgraph Browser
    SPA[Svelte SPA<br/>embedded assets]
  end
  subgraph pathward-server [pathward-server single binary]
    subgraph Proxy [proxy public TLS ingress :443]
      WEB[console web layer<br/>axum Router]
    end
    subgraph WebAdmin [services/webadmin]
      API[/admin/v1 JSON API/]
      MW[session + admin-role<br/>middleware]
    end
    RP[(RelayPool<br/>+enumerate)]
    HR[(HostRegistry<br/>+list)]
    ORCH[Pathways Orchestrator<br/>+list_all/+terminate]
    RS[(RoleStore<br/>dynamic checker)]
    CFG[ConfigHandle<br/>ArcSwap + overlay]
    MET[Metrics registry]
    AUD[(Audit Log)]
    SES[(Web SessionManager)]
    BK[(Backend KV)]
    CONN[OIDC connectors<br/>config]
  end
  SPA -->|HTTPS| WEB
  WEB -->|assets| SPA
  WEB --> MW --> API
  API --> RP & HR & ORCH & RS & CFG & MET & AUD & SES & BK & CONN
```

### Console web layer on the proxy ingress

Today the proxy's h2/http1.1 ALPN branch calls `serve_web(stream, connectors)`
— a bespoke single-request responder (`services/proxy/src/web.rs`). It cannot
serve a SPA + JSON API + streaming refresh. The design **replaces the bespoke
responder with a proper Axum `Router` served over the already-terminated TLS
stream** via a hyper connection serve. That Router merges:

- the **existing** login + OIDC handlers (ported from `web.rs` into axum
  handlers, behavior preserved);
- the embedded **SPA assets** (rust-embed) under `/web/admin/*` with SPA
  fallback to `index.html`;
- the **`/admin/v1/*` JSON API** (the `webadmin` router).

> **Risk (medium):** replacing the hand-rolled responder touches the proxy's
> public ingress path. Mitigation: port the existing routes 1:1 with their
> current tests kept green, land the axum swap as an isolated step before adding
> admin routes, and gate the whole console behind a config flag
> (`proxy.admin_ui_enabled`, default off) so it can be rolled out safely.

### Authentication & session flow

The console reuses the existing browser session primitives: the login portal
(password or OIDC) mints a web session via `pw_websession::SessionManager`, set
as an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Every `/admin/v1` request
passes through middleware that resolves the cookie → session → `Identity`, then
requires the `admin` role. There is no separate admin credential.

```mermaid
sequenceDiagram
  participant B as Browser
  participant W as Console web layer (proxy)
  participant S as SessionManager
  participant A as /admin/v1 API
  B->>W: GET /web/admin (no session)
  W-->>B: 302 /web/login
  B->>W: login (password / OIDC)
  W->>S: create_session(identity, roles)
  S-->>W: session token
  W-->>B: Set-Cookie pathward_session (HttpOnly, Secure, SameSite=Strict)
  B->>A: GET /admin/v1/relays (cookie + X-CSRF)
  A->>S: resolve(token) -> identity+roles
  alt roles contains "admin" and CSRF ok
    A-->>B: 200 JSON
  else
    A-->>B: 401 / 403
  end
```

CSRF: state-changing requests (`POST`/`PUT`/`DELETE`) require a double-submit
token — a non-`HttpOnly` `csrf` cookie echoed in an `X-CSRF-Token` header and
compared server-side — layered on top of `SameSite=Strict`.

---

## Components and Interfaces

### 3.1 `services/webadmin` crate (new)

Exposes `pub fn router(state: Arc<AdminState>) -> axum::Router` plus the admin
middleware. `AdminState` holds shared handles assembled in `main.rs`:

```rust
pub struct AdminState {
    pub sessions: Arc<dyn pw_websession::SessionManager>,
    pub checker:  Arc<dyn pw_rbac::Checker>,     // dynamic; see 3.9
    pub roles:    Arc<dyn pw_rbac::RoleStore>,   // new; see 3.9
    pub relays:   Arc<pw_tunnel::RelayPool>,     // enumerate; see 3.5
    pub hosts:    Arc<pw_pathways_remote::HostRegistry>, // list; see 3.6
    pub pathways: Option<Arc<pw_pathways_svc::Orchestrator>>,
    pub connectors: Arc<Vec<pw_proxy::OidcConnector>>, // redacted view; 3.8
    pub config:   Arc<pw_config::ConfigHandle>,  // new; see 3.11
    pub metrics:  Arc<pw_metrics::Metrics>,      // new; see 3.12
    pub audit:    Arc<dyn pw_audit::Log>,
    pub backend:  Arc<dyn pw_backend::Backend>,  // SCIM users/groups, locks
    pub cluster:  String,
}
```

Endpoint surface (all require `admin`; all reads idempotent):

| Method & path | Purpose | Req |
|---|---|---|
| `GET /admin/v1/session` | whoami (identity, roles, csrf bootstrap) | 1 |
| `POST /admin/v1/logout` | revoke current web session | 1 |
| `GET /admin/v1/overview` | dashboard summary counts + health | 2 |
| `GET /admin/v1/relays` | list connected relays | 3 |
| `GET /admin/v1/hosts` | list connected host agents | 4 |
| `GET /admin/v1/pathways` | list all Pathways (admin-scoped) | 5 |
| `GET /admin/v1/pathways/:id` | Pathway detail | 5 |
| `DELETE /admin/v1/pathways/:id` | terminate a Pathway | 5 |
| `GET /admin/v1/connectors` | list SSO connectors (secrets redacted) | 6 |
| `GET /admin/v1/roles` | list roles (builtin/config/editable flags) | 7 |
| `GET /admin/v1/roles/:name` | role detail | 7 |
| `POST /admin/v1/roles` | create editable role | 8 |
| `PUT /admin/v1/roles/:name` | update editable role | 8 |
| `DELETE /admin/v1/roles/:name` | delete editable role | 8 |
| `GET /admin/v1/users` / `POST` / `DELETE :name` | SCIM users | 9 |
| `GET /admin/v1/groups` / `POST` / `DELETE :name` | SCIM groups + bindings | 9 |
| `GET /admin/v1/config` | effective config, redacted, mutability flags | 10 |
| `PUT /admin/v1/config` | apply/stage config change | 11 |
| `GET /admin/v1/metrics` | metrics snapshot (JSON) | 12 |
| `GET /admin/v1/audit` | audit search (kind, limit) | 13 |
| `POST /admin/v1/locks` / `DELETE /admin/v1/locks/:target` | lock controls | 14 |

`POST /admin/v1/logout`, role mutation, config mutation, Pathway termination,
and lock changes each emit an audit event tagged with the acting identity.

#### Live refresh

The dashboard and live views poll their endpoints on a bounded interval
(default 5–10s, configurable). **Polling, not WebSockets/SSE**, is chosen first:
it is trivial over the existing single-shot proxy responder semantics, needs no
new long-lived connection handling, and the data volumes are small. An optional
SSE `GET /admin/v1/events` stream is noted as a future enhancement but is **not
in scope** to keep the proxy ingress change minimal.

### 3.2 Frontend (Svelte) + rust-embed

- Source under `services/webadmin/ui/` (SvelteKit static adapter or Vite +
  Svelte producing a static `dist/`).
- A `rust-embed` struct embeds `ui/dist` at compile time:

```rust
#[derive(rust_embed::RustEmbed)]
#[folder = "ui/dist"]
struct Assets;
```

- An axum fallback handler resolves `path` against `Assets`; on miss for a
  non-API path it serves `index.html` (client-side routing). Content types via
  `mime_guess`; long-cache headers for hashed asset filenames; `index.html`
  served `no-cache`.
- The build wires `npm ci && npm run build` ahead of the Rust build. To keep
  `cargo build` working without Node, `ui/dist` is committed OR a `build.rs`
  invokes the frontend build only when sources changed; the design recommends a
  committed `dist/` checked by CI to avoid a hard Node dependency in every Rust
  build. (Decision noted in §Key decisions.)
- Security headers middleware applies CSP (`default-src 'self'`),
  `X-Content-Type-Options: nosniff`, and `frame-ancestors 'none'`.

### 3.3 Proxy ingress integration

`services/proxy/src/web.rs` gains an axum `Router` builder
`console_router(state)` and the ingress serves it over the TLS stream via a
hyper connection (`hyper_util::server::conn::auto`) instead of the bespoke
loop. The existing `serve_web` tests are migrated to exercise the axum handlers
(login page, OIDC redirect, unknown-connector 404) so behavior is provably
unchanged. The console is mounted only when `proxy.admin_ui_enabled` is true.

### 3.4 Session & admin authorization middleware

A `from_fn` middleware:

1. extracts `pathward_session` cookie → `sessions.resolve(token)` →
   `(Identity, expiry)`; missing/expired ⇒ `401`.
2. on state-changing methods, validates the CSRF double-submit; mismatch ⇒
   `403`.
3. requires `identity.roles.contains("admin")`; else `403`.
4. inserts `Identity` into request extensions for handlers.

A lock created against the identity invalidates subsequent requests because
session resolution consults the existing lock store (same path used elsewhere).

### 3.5 Relay enumeration (`crates/tunnel`)

`RelayPool` currently stores `DashMap<String, Arc<Handle>>` and exposes only
`len`/`contains`. Add, without changing existing behavior:

```rust
pub struct RelayInfo { pub id: String, pub kind: RelayKind, pub connected_at: SystemTime }
pub enum RelayKind { ClusterNode, Pathway }   // derived from key prefix "pathway/"
impl RelayPool {
    pub fn list(&self) -> Vec<RelayInfo>;      // snapshot for the admin API
}
```

Registration is extended to record a `connected_at: SystemTime` alongside the
handle (the map value becomes a small struct). `RelayKind` is derived from the
key: `pathway/<id>` ⇒ `Pathway`, else `ClusterNode`. No secrets are exposed.

### 3.6 Host enumeration (`crates/pathways-remote`)

`HostRegistry` has no enumeration. Add:

```rust
pub struct HostInfo {
    pub host_id: String,
    pub caps: Capabilities,
    pub labels: BTreeMap<String,String>,
    pub capacity: u32,
    pub in_use: u32,
}
impl HostRegistry { pub async fn list(&self) -> Vec<HostInfo>; }
```

`in_use` reads the existing `AtomicU32`. `capacity == 0` is rendered as
"unbounded" in the UI. No handle/credential material is exposed.

### 3.7 Pathways admin listing / termination (`services/pathways`)

The existing `/auth/v1/pathways` GET is owner-scoped. Add orchestrator methods
the admin API calls directly (it holds `Arc<Orchestrator>`):

```rust
impl Orchestrator {
    pub async fn list_all(&self) -> Result<Vec<Pathway>>;        // every owner
    pub async fn admin_terminate(&self, id: &str) -> Result<()>; // existing teardown path
}
```

`list_all` reads the `PathwayStore` prefix scan that already backs owner-scoped
listing, without the owner filter. `admin_terminate` reuses the existing
teardown (transition toward `Terminating`/`Terminated`, release host slot, emit
`pathway.terminated`). The admin DTO includes id, owner, backend, host_id,
status, labels, created_at, expires_at, spec_digest, connect tunnel key.

### 3.8 SSO connectors view

A read-only projection of the configured `OidcConnector`s into a DTO that
**omits `client_secret`** and exposes name, issuer, scopes, username/claim keys,
and the login/callback route paths. No new storage.

### 3.9 Dynamic role store (`crates/rbac`) — **high risk**

To make roles editable at runtime without restart, RBAC moves from a fixed
`RoleChecker::new(Vec<Role>)` to a store-backed dynamic checker:

```rust
#[async_trait]
pub trait RoleStore: Send + Sync {
    async fn list(&self) -> Result<Vec<StoredRole>>;
    async fn get(&self, name: &str) -> Result<Option<StoredRole>>;
    async fn put(&self, role: Role) -> Result<()>;     // editable roles only
    async fn delete(&self, name: &str) -> Result<()>;  // editable roles only
}

pub struct StoredRole { pub role: Role, pub origin: RoleOrigin }
pub enum RoleOrigin { Builtin, Config, Editable } // first two immutable
```

- A `BackendRoleStore` persists `Editable` roles under the KV prefix
  `/roles/` (`pw_backend::Backend`). `Builtin` and `Config` roles are seeded
  from `builtin_roles()` + operator config and served read-only.
- A `DynamicChecker` implements the existing `Checker` trait. It holds an
  `arc_swap::ArcSwap<BTreeMap<String, Role>>` cache built from
  builtins ∪ config ∪ store. Writes (`put`/`delete`) refresh the snapshot, so
  **subsequent authorization decisions see the change with no restart**.
  Reads are lock-free, preserving the hot-path performance of `RoleChecker`.
- Validation on `put`: unique name; cannot shadow a `Builtin`/`Config` name;
  every `ResourceKind`/`Action` must deserialize; label selectors well-formed.
  Invalid input ⇒ `400`, no write (atomic check-then-swap on the store).
- Deny-by-default and deny-precedence semantics are unchanged — only the role
  catalog source changes.

> **Risk (high):** RBAC is the authorization core. Mitigation: `DynamicChecker`
> reuses the exact `rule_matches`/`selector_matches` logic (extract the current
> `RoleChecker` evaluation into a shared free function evaluated against the
> snapshot), so the decision algorithm is byte-for-byte the same and covered by
> the existing RBAC test suite plus new store/snapshot tests. The store is
> additive; if `admin_ui_enabled` is off, the seeded snapshot equals today's
> static catalog.

### 3.10 Users & groups (reuse SCIM)

`/admin/v1/users` and `/admin/v1/groups` proxy to the existing SCIM-backed
stores (`/scim/v2/Users`, `/scim/v2/Groups`) via the `Backend` handle and the
existing `group_role_bindings` map. Group role bindings are editable through the
existing mechanism. No new storage; the admin API is a thin, audited wrapper.

### 3.11 Config inspection + runtime mutation (`crates/config`) — **high risk**

Add a runtime handle the services read through:

```rust
pub struct ConfigHandle {
    current: arc_swap::ArcSwap<Root>,   // effective config
    overlay: Arc<dyn pw_backend::Backend>, // persisted pending-restart changes
}
impl ConfigHandle {
    pub fn snapshot(&self) -> Arc<Root>;
    pub async fn apply(&self, change: ConfigPatch, actor: &str) -> Result<ApplyOutcome>;
}
pub enum ApplyOutcome { AppliedLive, StagedPendingRestart }
```

- **Effective config view (Req 10):** `GET /admin/v1/config` returns
  `snapshot()` serialized with secret fields redacted (join tokens, client
  secrets) and a per-field `mutable_at_runtime: bool` map.
- **Runtime-mutable subset (Req 11):** a fixed allowlist applied live by
  swapping the value the consuming component reads through `ConfigHandle`:
  - `debug` log level (already a runtime concept);
  - `pathways.*` — `default_backend`, `readiness_timeout_secs`, `max_total`,
    `host_select_labels`, `role_limits` (the orchestrator reads its effective
    limits from the handle rather than a startup copy);
  - `auth.max_join_attempts_per_ip`, `auth.cert_ttl` caps (the rate limiter and
    TTL caps read from the handle).
  Each consumer that participates must read through `ConfigHandle::snapshot()`
  on use; that wiring is the bulk of the work and is staged behind the flag.
- **Everything else (pending-restart):** `apply` validates the patch with the
  same `serde(deny_unknown_fields)` + `Root::validate` path used at load,
  persists it to the `overlay` store, and returns `StagedPendingRestart`. On
  next startup the loader merges the overlay after env overrides. The UI marks
  these fields "pending restart" rather than implying immediate effect.
- Every `apply` emits an audit event with actor and before/after (redacted).

> **Risk (high):** no runtime config mutation exists today and making consumers
> read through a live handle is invasive. Mitigation: ship the runtime-mutable
> subset **incrementally** — start with `pathways.*` and log level (contained,
> already nearly dynamic), with all other fields staged pending-restart from day
> one. The subset can grow later without changing the API. Validation reuses the
> existing strict loader, so a bad patch can never half-apply.

### 3.12 Metrics (`crates/metrics`, new lightweight)

A small `Metrics` struct of atomic counters plus on-demand gauges; **no new
metrics framework dependency**.

```rust
pub struct Metrics {
    pub auth_certs_issued: AtomicU64,
    pub auth_failures: AtomicU64,
    pub pathways_created: AtomicU64,
    // gauges computed on read from live structures:
}
pub struct MetricsSnapshot {
    pub relays_connected: usize,
    pub hosts_connected: usize,
    pub host_capacity_in_use: u32,
    pub host_capacity_total: u32,
    pub pathways_by_status: BTreeMap<String, usize>, // Pending/Ready/...
    pub connectors_configured: usize,
    pub auth_certs_issued: u64,
    pub auth_failures: u64,
}
```

- Gauges derive on demand from `RelayPool::list()`, `HostRegistry::list()`, and
  the Pathways store — guaranteeing consistency with the enumeration endpoints
  (Req 12).
- Counters are incremented at the existing auth issuance/failure sites.
- `GET /admin/v1/metrics` returns `MetricsSnapshot` as JSON; the existing
  debug `/metrics` is extended to format the same source as Prometheus
  exposition (the design adds a `MetricsSource` the debug service reads), so the
  two surfaces never diverge.

### 3.13 Audit & locks (reuse)

`/admin/v1/audit` wraps the existing admin-only audit search (`kind`, `limit`)
and surfaces the `audit.buffer_overflow` marker when present. `/admin/v1/locks`
wraps the existing lock create/delete. Both are thin, audited wrappers over
established endpoints.

---

## Data Models

DTOs are serde structs in `services/webadmin`; all timestamps are RFC3339
strings; all are read projections that never include secrets.

```rust
// Req 2
struct Overview {
    relays: usize, hosts: usize,
    pathways: BTreeMap<String, usize>,   // status -> count
    connectors: usize,
    auth_healthy: bool, proxy_healthy: bool,
}
// Req 3
struct RelayDto { id: String, kind: String, connected_at: String }
// Req 4
struct HostDto { host_id: String, labels: BTreeMap<String,String>,
                 capabilities: Capabilities, capacity: u32, in_use: u32, unbounded: bool }
// Req 5
struct PathwayDto { id: String, owner: String, backend: String,
                    host_id: Option<String>, status: String,
                    labels: BTreeMap<String,String>,
                    created_at: String, expires_at: String,
                    spec_digest: String, tunnel_key: Option<String> }
// Req 6
struct ConnectorDto { name: String, issuer: String, scopes: String,
                      username_claim: String, claim_key: String,
                      login_path: String, callback_path: String } // no secret
// Req 7/8
struct RoleDto { name: String, origin: String, // builtin|config|editable
                 allow: Vec<Rule>, deny: Vec<Rule>, editable: bool }
// Req 10/11
struct ConfigView { effective: serde_json::Value, // redacted Root
                    mutability: BTreeMap<String, bool>, pending_restart: Vec<String> }
struct ConfigPatch { path: String, value: serde_json::Value } // validated server-side
// Req 12
struct MetricsSnapshot { /* as in 3.12 */ }
```

Persisted records (KV `Backend`):

- Editable roles: key `/roles/<name>` → `Role` (JSON).
- Config overlay: key `/config/overlay` → list of applied `ConfigPatch`
  (pending-restart) entries.

---

## Error Handling

- **AuthN/AuthZ:** missing/expired session ⇒ `401`; non-admin ⇒ `403`; CSRF
  failure ⇒ `403`. The SPA routes 401 → login, renders 403 as an explicit
  "insufficient privileges" state (Req 1).
- **Validation:** malformed role/config/patch ⇒ `400` with a field-level
  message and **no partial write** (atomic check-then-commit). Reuses the strict
  `serde(deny_unknown_fields)` loader and RBAC validators.
- **Conflict:** editing/deleting a `Builtin`/`Config` role, or a duplicate role
  name ⇒ `409` with explanation (Req 8).
- **Upstream unavailable:** a data source down ⇒ the dashboard tile/view shows
  an explicit error state; the API returns `503` for that resource rather than a
  zero presented as truth (Req 2).
- **No panics:** every handler returns `Result`; all error paths map through a
  central `IntoResponse` error type. Honors workspace bans on
  `unwrap`/`expect`/`panic`; `scripts/check-no-panic.sh` stays clean.
- **Fail-closed:** any ambiguity in authz (unresolved session, unknown role,
  uncertain lock state) denies. Pathway termination failures surface the error;
  they never leave the UI implying success.

---

## Testing Strategy

TDD per the workspace cadence (RED → GREEN → clippy) for every new crate/module.

- **rbac:** new tests for `BackendRoleStore` CRUD, snapshot refresh after
  `put`/`delete` taking effect on the next decision, rejection of
  builtin/config shadowing, and parity tests asserting `DynamicChecker` and the
  old `RoleChecker` produce identical decisions over the existing fixtures.
- **tunnel:** `RelayPool::list` returns correct ids/kinds/`connected_at`;
  removed relays drop from the snapshot; `pathway/<id>` classified as `Pathway`.
- **pathways-remote:** `HostRegistry::list` reflects `in_use`/capacity and
  drops disconnected hosts.
- **pathways svc:** `list_all` returns across owners; `admin_terminate` drives
  the existing teardown and emits `pathway.terminated`.
- **config:** runtime-mutable patch applies live via `ConfigHandle` and is
  visible through `snapshot()`; non-mutable patch validates, persists to
  overlay, returns `StagedPendingRestart`, and merges on reload; invalid patch
  rejected with no write.
- **metrics:** snapshot gauges equal the enumeration endpoints within a refresh;
  counters increment at issuance/failure sites; debug `/metrics` and
  `/admin/v1/metrics` derive from the same source.
- **webadmin:** middleware unit tests (401 no session, 403 non-admin, 403 CSRF
  mismatch, 200 admin); per-endpoint handler tests with a mock `AdminState`;
  secret-redaction assertions for connectors and config; audit-event emission on
  every mutation.
- **proxy ingress:** ported login/OIDC axum handlers keep the existing
  `web.rs` test assertions green; SPA fallback serves `index.html` for unknown
  client routes and 404s unknown `/admin/v1`.
- **frontend:** Svelte component/unit tests for the views; a smoke test that the
  embedded `Assets` contains `index.html` and the bundle is non-empty.
- **security:** integration tests asserting every `/admin/v1` route rejects a
  non-admin session and that no endpoint response contains known secret markers.

---

## Key Design Decisions & Rationale

1. **Serve the console on the proxy public ingress (not the internal auth
   addr).** Matches Teleport's model and the browser's only reachable TLS
   endpoint; avoids exposing the internal auth listener. Cost: a bounded refactor
   of the proxy's bespoke responder to axum — flagged and isolated behind a flag.
2. **Single `AdminState` assembled in `main.rs`.** The admin API spans proxy-side
   (relays/hosts) and auth-side (orchestrator/audit/sessions/store) state; the
   one-binary supervisor lets us share `Arc`s directly instead of cross-service
   HTTP, keeping the API a thin, in-process aggregator.
3. **Dynamic role store via `ArcSwap` snapshot.** Delivers runtime-editable
   permissions (Req 8) while preserving lock-free, deny-by-default evaluation by
   reusing the exact decision function. Builtin/config roles stay immutable.
4. **Config: small runtime-mutable allowlist + pending-restart overlay for the
   rest.** Honestly bounds what can change live (the approved model) instead of
   pretending the whole config is hot-reloadable; validation reuses the strict
   loader so nothing half-applies.
5. **Polling over WebSockets/SSE for live views.** Small data, no long-lived
   connection handling on the proxy ingress, simplest correct thing; SSE noted
   as a future option.
6. **No new heavyweight deps.** rust-embed + a hand-rolled atomic `Metrics` +
   `arc_swap` (already a natural fit) keep the binary lean and the embedded
   payload small (Svelte compiles to vanilla JS).
7. **Feature-flagged rollout (`proxy.admin_ui_enabled`, default off).** Every
   invasive change (ingress refactor, dynamic checker, config handle) is inert
   when the flag is off, so the console ships incrementally without risk to
   existing behavior.

## Risks & Mitigations (summary)

| Risk | Severity | Mitigation |
|---|---|---|
| Proxy ingress refactor (bespoke → axum) on the public path | Medium | Port routes 1:1 with existing tests; land before admin routes; behind flag |
| Dynamic RBAC store is the authorization core | High | Reuse exact decision fn; parity tests vs. `RoleChecker`; additive; flag-gated |
| Runtime config mutation invasive across consumers | High | Ship minimal subset (pathways + log level) live, rest pending-restart; strict-loader validation; grow later |
| Frontend build coupling Rust build to Node | Low | Commit `ui/dist` (CI-verified) so `cargo build` needs no Node |
| Secret leakage via new read endpoints | High | Central redaction DTOs; security tests asserting no secrets in any response |
| Audit log is in-memory (overflow loses events) | Low | Out of scope to persist; surface `audit.buffer_overflow` so loss is visible |
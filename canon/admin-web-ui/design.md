---
schema_version: 1
id: OKF-Q74G7WX5JC7E
type: design
---

# Design Document — Admin Web UI

## Context

The Admin Web UI is a Teleport-style single-page console for cluster
administrators, delivered **inside the existing `pathward-server` binary**
with no separate web server. It surfaces live cluster state (relays, host
agents, Pathways VMs, SSO connectors), lets admins view/create/edit
permissions (roles) and users/groups, exposes auth/proxy configuration for
inspection and a defined runtime-mutable subset for modification, and
provides read access to the audit log plus lock controls.

The feature has two halves: a **frontend** — a Svelte SPA compiled to static
vanilla JS, embedded into the binary at compile time with **rust-embed**,
served over the existing proxy public TLS ingress — and a **backend** — a new
`services/webadmin` Axum crate exposing a JSON admin API under `/admin/v1/*`,
plus the supporting backend capabilities the API needs but that do not exist
today: relay enumeration, host enumeration, admin-scoped Pathways listing, a
persistent editable role store, a runtime config handle, and live metrics.

The guiding constraint surfaced during analysis is that roughly half of this
work is new backend surface, not frontend. The two highest-risk items —
runtime config mutation and the dynamic role store — are called out
explicitly wherever they appear in the design.

## User Need

Cluster administrators currently have no graphical administration surface and
must operate the cluster entirely through CLIs, raw HTTP endpoints, and
static YAML configuration, with near-zero observability (relays tracked only
as an opaque count, host registry not enumerable, `/metrics` essentially
empty). Administrators need a single web console, reachable over the
existing TLS ingress, to view live cluster state at a glance, manage
permissions and users/groups, inspect and safely tune configuration, and
review/act on audit and lock events — without hand-editing YAML or
restarting services for every change.

## Design

### Where the console runs

All pathwarden services run as one process under the `pathward-server`
supervisor. The browser's only public entry point is the **proxy TLS
ingress** (443). The auth service listens on an internal address and owns
most of the queryable data (orchestrator, audit log, session manager, backend
KV store); the proxy owns the live relay/host connection state. Because the
admin API spans both services' state, the shared handles are assembled
**once in `bins/pathward-server/src/main.rs`** and injected into a single
`AdminState`. The console (SPA + `/admin/v1` API) is served on the proxy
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

Today the proxy's h2/http1.1 ALPN branch calls `serve_web(stream,
connectors)` — a bespoke single-request responder
(`services/proxy/src/web.rs`) that cannot serve a SPA + JSON API + streaming
refresh. The design replaces it with a proper Axum `Router` served over the
already-terminated TLS stream via a hyper connection serve, merging: the
existing login + OIDC handlers (ported from `web.rs` into axum handlers,
behavior preserved), the embedded SPA assets (rust-embed) under
`/web/admin/*` with SPA fallback to `index.html`, and the `/admin/v1/*` JSON
API (the `webadmin` router). The console is mounted only when
`proxy.admin_ui_enabled` is true.

### Authentication & session flow

The console reuses the existing browser session primitives: the login portal
(password or OIDC) mints a web session via `pw_websession::SessionManager`,
set as an `HttpOnly`, `Secure`, `SameSite=Strict` cookie. Every `/admin/v1`
request passes through middleware that resolves the cookie → session →
`Identity`, then requires the `admin` role. There is no separate admin
credential.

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

A `from_fn` middleware: (1) extracts `pathward_session` cookie →
`sessions.resolve(token)` → `(Identity, expiry)`; missing/expired ⇒ `401`;
(2) on state-changing methods, validates the CSRF double-submit; mismatch ⇒
`403`; (3) requires `identity.roles.contains("admin")`; else `403`; (4)
inserts `Identity` into request extensions for handlers. A lock created
against the identity invalidates subsequent requests because session
resolution consults the existing lock store.

### Components and interfaces

**`services/webadmin` crate (new)** exposes `pub fn router(state:
Arc<AdminState>) -> axum::Router` plus the admin middleware. `AdminState`
holds shared handles assembled in `main.rs`:

```rust
pub struct AdminState {
    pub sessions: Arc<dyn pw_websession::SessionManager>,
    pub checker:  Arc<dyn pw_rbac::Checker>,     // dynamic; see role store
    pub roles:    Arc<dyn pw_rbac::RoleStore>,   // new
    pub relays:   Arc<pw_tunnel::RelayPool>,     // enumerate
    pub hosts:    Arc<pw_pathways_remote::HostRegistry>, // list
    pub pathways: Option<Arc<pw_pathways_svc::Orchestrator>>,
    pub connectors: Arc<Vec<pw_proxy::OidcConnector>>, // redacted view
    pub config:   Arc<pw_config::ConfigHandle>,  // new
    pub metrics:  Arc<pw_metrics::Metrics>,      // new
    pub audit:    Arc<dyn pw_audit::Log>,
    pub backend:  Arc<dyn pw_backend::Backend>,  // SCIM users/groups, locks
    pub cluster:  String,
}
```

Endpoint surface (all require `admin`; all reads idempotent):

| Method & path | Purpose |
|---|---|
| `GET /admin/v1/session` | whoami (identity, roles, csrf bootstrap) |
| `POST /admin/v1/logout` | revoke current web session |
| `GET /admin/v1/overview` | dashboard summary counts + health |
| `GET /admin/v1/relays` | list connected relays |
| `GET /admin/v1/hosts` | list connected host agents |
| `GET /admin/v1/pathways`, `GET .../:id`, `DELETE .../:id` | list/detail/terminate Pathways (admin-scoped) |
| `GET /admin/v1/connectors` | list SSO connectors (secrets redacted) |
| `GET /admin/v1/roles`, `GET .../:name`, `POST`, `PUT .../:name`, `DELETE .../:name` | role list/detail/CRUD |
| `GET/POST/DELETE /admin/v1/users`, `/groups` | SCIM users/groups |
| `GET /admin/v1/config`, `PUT /admin/v1/config` | effective config view; apply/stage change |
| `GET /admin/v1/metrics` | metrics snapshot (JSON) |
| `GET /admin/v1/audit` | audit search (kind, limit) |
| `POST /admin/v1/locks`, `DELETE /admin/v1/locks/:target` | lock controls |

`POST /admin/v1/logout`, role mutation, config mutation, Pathway
termination, and lock changes each emit an audit event tagged with the
acting identity.

The dashboard and live views poll their endpoints on a bounded interval
(default 5–10s, configurable). Polling — not WebSockets/SSE — is used: it is
trivial over the existing single-shot proxy responder semantics, needs no new
long-lived connection handling, and data volumes are small. An optional SSE
`GET /admin/v1/events` stream is noted as a future enhancement, not in scope.

**Frontend (Svelte) + rust-embed:** source lives under
`services/webadmin/ui/` (SvelteKit static adapter or Vite + Svelte producing
a static `dist/`). A `rust-embed` struct embeds `ui/dist` at compile time:

```rust
#[derive(rust_embed::RustEmbed)]
#[folder = "ui/dist"]
struct Assets;
```

An axum fallback handler resolves `path` against `Assets`; on miss for a
non-API path it serves `index.html` (client-side routing), with content
types via `mime_guess`, long-cache headers for hashed asset filenames, and
`index.html` served `no-cache`. The design recommends a committed `dist/`
(CI-verified) rather than wiring `npm ci && npm run build` into the Rust
build, to avoid a hard Node dependency in every Rust build. Security headers
middleware applies CSP (`default-src 'self'`), `X-Content-Type-Options:
nosniff`, and `frame-ancestors 'none'`.

**Relay enumeration (`crates/tunnel`):** `RelayPool` currently stores
`DashMap<String, Arc<Handle>>` and exposes only `len`/`contains`. Add:

```rust
pub struct RelayInfo { pub id: String, pub kind: RelayKind, pub connected_at: SystemTime }
pub enum RelayKind { ClusterNode, Pathway }   // derived from key prefix "pathway/"
impl RelayPool {
    pub fn list(&self) -> Vec<RelayInfo>;      // snapshot for the admin API
}
```

Registration is extended to record a `connected_at: SystemTime` alongside the
handle. `RelayKind` is derived from the key: `pathway/<id>` ⇒ `Pathway`, else
`ClusterNode`. No secrets are exposed.

**Host enumeration (`crates/pathways-remote`):** `HostRegistry` has no
enumeration today. Add:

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

**Pathways admin listing / termination (`services/pathways`):** the existing
`/auth/v1/pathways` GET is owner-scoped. Add orchestrator methods the admin
API calls directly (it holds `Arc<Orchestrator>`):

```rust
impl Orchestrator {
    pub async fn list_all(&self) -> Result<Vec<Pathway>>;        // every owner
    pub async fn admin_terminate(&self, id: &str) -> Result<()>; // existing teardown path
}
```

`list_all` reads the `PathwayStore` prefix scan that already backs
owner-scoped listing, without the owner filter. `admin_terminate` reuses the
existing teardown (transition toward `Terminating`/`Terminated`, release host
slot, emit `pathway.terminated`). The admin DTO includes id, owner, backend,
host_id, status, labels, created_at, expires_at, spec_digest, connect tunnel
key.

**SSO connectors view:** a read-only projection of the configured
`OidcConnector`s into a DTO that **omits `client_secret`** and exposes name,
issuer, scopes, username/claim keys, and the login/callback route paths. No
new storage.

**Dynamic role store (`crates/rbac`):** RBAC moves from a fixed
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

A `BackendRoleStore` persists `Editable` roles under the KV prefix `/roles/`
(`pw_backend::Backend`). `Builtin` and `Config` roles are seeded from
`builtin_roles()` + operator config and served read-only. A
`DynamicChecker` implements the existing `Checker` trait, holding an
`arc_swap::ArcSwap<BTreeMap<String, Role>>` cache built from builtins ∪
config ∪ store; writes (`put`/`delete`) refresh the snapshot so subsequent
authorization decisions see the change with no restart, while reads stay
lock-free. Validation on `put`: unique name; cannot shadow a
`Builtin`/`Config` name; every `ResourceKind`/`Action` must deserialize;
label selectors well-formed. Invalid input ⇒ `400`, no write. Deny-by-default
and deny-precedence semantics are unchanged — only the role catalog source
changes.

**Users & groups (reuse SCIM):** `/admin/v1/users` and `/admin/v1/groups`
proxy to the existing SCIM-backed stores (`/scim/v2/Users`, `/scim/v2/Groups`)
via the `Backend` handle and the existing `group_role_bindings` map. No new
storage; the admin API is a thin, audited wrapper.

**Config inspection + runtime mutation (`crates/config`):** add a runtime
handle the services read through:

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

`GET /admin/v1/config` returns `snapshot()` serialized with secret fields
redacted (join tokens, client secrets) and a per-field `mutable_at_runtime:
bool` map. The runtime-mutable subset is a fixed allowlist applied live by
swapping the value the consuming component reads through `ConfigHandle`:
`debug` log level; `pathways.*` (`default_backend`,
`readiness_timeout_secs`, `max_total`, `host_select_labels`, `role_limits`,
read by the orchestrator from the handle rather than a startup copy); and
`auth.max_join_attempts_per_ip`, `auth.cert_ttl` caps (read by the rate
limiter and TTL caps from the handle). Everything else is pending-restart:
`apply` validates the patch with the same `serde(deny_unknown_fields)` +
`Root::validate` path used at load, persists it to the `overlay` store, and
returns `StagedPendingRestart`; on next startup the loader merges the
overlay after env overrides, and the UI marks these fields "pending restart"
rather than implying immediate effect. Every `apply` emits an audit event
with actor and before/after (redacted).

**Metrics (`crates/metrics`, new lightweight):** a small `Metrics` struct of
atomic counters plus on-demand gauges, with no new metrics framework
dependency:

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

Gauges derive on demand from `RelayPool::list()`, `HostRegistry::list()`,
and the Pathways store, guaranteeing consistency with the enumeration
endpoints. Counters increment at the existing auth issuance/failure sites.
`GET /admin/v1/metrics` returns `MetricsSnapshot` as JSON; the existing debug
`/metrics` is extended to format the same source as Prometheus exposition (a
shared `MetricsSource`), so the two surfaces never diverge.

**Audit & locks (reuse):** `/admin/v1/audit` wraps the existing admin-only
audit search (`kind`, `limit`) and surfaces the `audit.buffer_overflow`
marker when present. `/admin/v1/locks` wraps the existing lock create/delete.
Both are thin, audited wrappers over established endpoints.

### Data models

DTOs are serde structs in `services/webadmin`; all timestamps are RFC3339
strings; all are read projections that never include secrets.

```rust
struct Overview {
    relays: usize, hosts: usize,
    pathways: BTreeMap<String, usize>,   // status -> count
    connectors: usize,
    auth_healthy: bool, proxy_healthy: bool,
}
struct RelayDto { id: String, kind: String, connected_at: String }
struct HostDto { host_id: String, labels: BTreeMap<String,String>,
                 capabilities: Capabilities, capacity: u32, in_use: u32, unbounded: bool }
struct PathwayDto { id: String, owner: String, backend: String,
                    host_id: Option<String>, status: String,
                    labels: BTreeMap<String,String>,
                    created_at: String, expires_at: String,
                    spec_digest: String, tunnel_key: Option<String> }
struct ConnectorDto { name: String, issuer: String, scopes: String,
                      username_claim: String, claim_key: String,
                      login_path: String, callback_path: String } // no secret
struct RoleDto { name: String, origin: String, // builtin|config|editable
                 allow: Vec<Rule>, deny: Vec<Rule>, editable: bool }
struct ConfigView { effective: serde_json::Value, // redacted Root
                    mutability: BTreeMap<String, bool>, pending_restart: Vec<String> }
struct ConfigPatch { path: String, value: serde_json::Value } // validated server-side
struct MetricsSnapshot { /* as above */ }
```

Persisted records (KV `Backend`): editable roles under key `/roles/<name>` →
`Role` (JSON); config overlay under key `/config/overlay` → list of applied
`ConfigPatch` (pending-restart) entries.

### Error handling

AuthN/AuthZ: missing/expired session ⇒ `401`; non-admin ⇒ `403`; CSRF
failure ⇒ `403` (the SPA routes 401 to login, renders 403 as an explicit
"insufficient privileges" state). Validation: malformed role/config/patch ⇒
`400` with a field-level message and no partial write (atomic
check-then-commit, reusing the strict loader and RBAC validators). Conflict:
editing/deleting a `Builtin`/`Config` role, or a duplicate role name ⇒ `409`
with explanation. Upstream unavailable: a data source down shows an explicit
error state on the dashboard tile/view; the API returns `503` for that
resource rather than a zero presented as truth. No panics: every handler
returns `Result`; all error paths map through a central `IntoResponse` error
type, honoring workspace bans on `unwrap`/`expect`/`panic`. Fail-closed: any
ambiguity in authz (unresolved session, unknown role, uncertain lock state)
denies; Pathway termination failures surface the error and never leave the
UI implying success.

## Constraints

- One self-contained binary; the browser reaches the console at the proxy
  public address, exactly like Teleport serves its UI on the proxy.
- Server-side `admin`-role enforcement on every endpoint; the SPA is never
  the security boundary.
- Additive: reuse existing stores, traits, and endpoints (SCIM, audit,
  locks, web sessions, OIDC) rather than duplicating them.
- No new heavyweight dependencies; honor the workspace bans
  (`#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic`, explicit
  `Result`).
- Secrets (CA private keys, connector client secrets, join tokens, session
  signing material) must never appear in any console API response.
- State-changing endpoints must validate/sanitize input at the boundary and
  be protected against CSRF; admin actions that mutate cluster state must be
  auditable with the acting identity.
- Standard browser hardening headers (CSP, `X-Content-Type-Options`,
  frame-ancestors restriction) are required for the self-hosted
  single-origin SPA.
- The proxy ingress refactor (bespoke responder → axum) touches the public
  ingress path; it is gated behind a config flag (`proxy.admin_ui_enabled`,
  default off) so the console can be rolled out safely.
- Runtime config mutation and the dynamic role store are the two
  highest-risk items: RBAC is the authorization core, and no runtime config
  mutation exists anywhere in the codebase today.
- Non-goals / out of scope: end-user self-service portal; editing
  built-in/config-derived roles; durable audit persistence (remains the
  in-memory ring buffer); mutating config fields outside the
  runtime-mutable subset beyond staging them pending-restart;
  multi-cluster administration.

## Rationale

1. **Serve the console on the proxy public ingress (not the internal auth
   addr).** Matches Teleport's model and the browser's only reachable TLS
   endpoint; avoids exposing the internal auth listener. Cost: a bounded
   refactor of the proxy's bespoke responder to axum — flagged and isolated
   behind a flag.
2. **Single `AdminState` assembled in `main.rs`.** The admin API spans
   proxy-side (relays/hosts) and auth-side (orchestrator/audit/sessions/store)
   state; the one-binary supervisor lets the design share `Arc`s directly
   instead of cross-service HTTP, keeping the API a thin, in-process
   aggregator.
3. **Dynamic role store via `ArcSwap` snapshot.** Delivers runtime-editable
   permissions while preserving lock-free, deny-by-default evaluation by
   reusing the exact decision function. Builtin/config roles stay immutable.
4. **Config: small runtime-mutable allowlist + pending-restart overlay for
   the rest.** Honestly bounds what can change live instead of pretending the
   whole config is hot-reloadable; validation reuses the strict loader so
   nothing half-applies.
5. **Polling over WebSockets/SSE for live views.** Small data, no
   long-lived connection handling on the proxy ingress, simplest correct
   thing; SSE noted as a future option.
6. **No new heavyweight deps.** rust-embed + a hand-rolled atomic `Metrics`
   + `arc_swap` (already a natural fit) keep the binary lean and the
   embedded payload small (Svelte compiles to vanilla JS).
7. **Feature-flagged rollout (`proxy.admin_ui_enabled`, default off).**
   Every invasive change (ingress refactor, dynamic checker, config handle)
   is inert when the flag is off, so the console ships incrementally without
   risk to existing behavior.

## Alternatives

- **Internal auth listener instead of the proxy public ingress** was
  considered and rejected: it would not match the browser's only reachable
  TLS endpoint and would expose the internal auth listener.
- **WebSockets/SSE for live refresh** was considered against polling and
  rejected for the initial scope: it requires new long-lived connection
  handling on the proxy ingress for little benefit given the small data
  volumes; an SSE `GET /admin/v1/events` stream is left as a future
  enhancement rather than in-scope.
- **Hot-reloading the entire configuration live** was considered and
  rejected in favor of a small runtime-mutable allowlist plus a
  pending-restart overlay for everything else, since making all consumers
  read through a live handle was judged too invasive to do safely in one
  pass.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-YGAT459AEWJ1

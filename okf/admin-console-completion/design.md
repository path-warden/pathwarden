---
type: "API Reference"
title: "Design Document — Admin Console Completion"
description: "This feature takes the flaggated admin console from \"surface built\" to \"actually usable in production.\" The center of gravity is login: pathwarden has no credential backend, so a f"
resource: "admin-console-completion/design.md"
tags:
  - "admin"
  - "console"
  - "completion"
  - "design"
  - "document"
  - "overview"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document — Admin Console Completion

> [!summary]
> - security: every /admin/v1 and web-user route rejects non-admin/unauthenticated; no response contains a known secret marker; bootstrap password appears only in the one intended log line.

## Overview

This feature takes the flag-gated admin console from "surface built" to "actually usable in
production." The center of gravity is **login**: pathwarden has no credential backend, so a fresh
admin with only a browser cannot get in. We add a **local web-user store** (username + bcrypt
password + roles) as the required, self-contained login path, bootstrapped with an initial admin,
and we **unify the browser web layer into a single Axum app** so login works whether or not the
console is enabled. The remaining items close functional holes (real health, lock listing + UI, SCIM
mutations, cluster-wide dynamic RBAC, config fidelity, deeper metrics) and reconcile the frontend so
the committed `ui/dist` bundle is canonical. OIDC SSO is designed as an optional federation connector
but may be deferred.

Everything stays behind `admin_ui_enabled` for the console API/assets; **login is always served**.
No new heavy dependencies: password hashing reuses `bcrypt` (already used by join tokens), sessions
reuse `pw_websession::SessionManager`, health reuses the debug `HealthCheck` trait.

### Goals

- A brand-new cluster is loginable from a browser with no CLI cert and no external IdP.
- One coherent Axum web layer; the bespoke HTTP responder is retired.
- Role edits in the console govern authorization cluster-wide, not just Pathways.
- The shipped UI and its source are the same artifact.

### Non-goals

Internal OIDC *server*, cert/mTLS browser login, the CLI device-flow → session bridge, multi-cluster
admin (all explicitly out of scope per requirements).

---

## Architecture

### The unified web layer

Today the proxy's Web ALPN route calls a bespoke single-shot responder (`web::serve_web`/`handle`),
and the admin console is bridged in for `/admin/v1` + `/web/admin` only. This design **retires the
bespoke responder** and routes the entire Web ALPN connection into one Axum **web app**, served over
the terminated TLS stream by the existing single-request oneshot bridge (`bridge_console`,
generalized and renamed `bridge_web`).

```mermaid
graph TD
  Browser -->|HTTPS Web ALPN| Ingress[proxy TLS ingress]
  Ingress -->|bridge_web: read req, oneshot| WebApp[axum web_app Router]
  subgraph WebApp
    Login[/web/login GET+POST, /web/logout/]
    SSO[/web/sso/oidc/* optional/]
    Portal[/web, /web/ portal/]
    Console[console: /web/admin assets + /admin/v1 API<br/>merged only when admin_ui_enabled]
  end
  Login --> WUS[(WebUserStore<br/>bcrypt)]
  Login --> SM[(SessionManager)]
  Console --> Admin[AdminState handles]
```

- `web_app` is built in `pathward-server` and passed to the proxy (the proxy stays decoupled — it
  serves whatever Router it's given). It is **always present** (login must work); the console subtree
  is merged into it only when `admin_ui_enabled`.
- The proxy's `serve`/`dispatch` parameter changes from `console: Option<Router>` to
  `web: Option<Router>`; the Web ALPN arm bridges to it (falling back to a minimal 503 page if
  `None`, which shouldn't happen in normal operation).

> **Risk (medium):** retiring the bespoke responder touches the public ingress path. Mitigation: the
> oneshot bridge already exists and is tested; the login/portal/SSO behaviors are re-expressed as
> Axum handlers with the existing `web.rs` tests migrated to assert identical output before any new
> login logic is added.

### Local web-user login flow

```mermaid
sequenceDiagram
  participant B as Browser
  participant W as web_app (login)
  participant U as WebUserStore (bcrypt)
  participant S as SessionManager
  B->>W: GET /web/login
  W-->>B: login page (public)
  B->>W: POST /web/login {username, password}
  W->>U: verify(username, password)
  alt valid
    U-->>W: roles
    W->>S: issue(username, roles, traits, ttl, "local")
    S-->>W: session token
    W-->>B: 302 /web/admin + Set-Cookie pathward_session (HttpOnly, Secure, SameSite)
    B->>W: GET /admin/v1/session
    W-->>B: 200 identity + Set-Cookie csrf (SameSite=Strict)
  else invalid
    W-->>B: 401 login page (error state)
  end
```

### Bootstrap

At startup `pathward-server` ensures an admin web user exists:
1. If `PATHWARD_WEB_ADMIN_USER` + `PATHWARD_WEB_ADMIN_PASSWORD` are set → upsert that user with the
   `admin` role.
2. Else if the store has zero web users → create `admin` with a random password and `tracing::warn!`
   it exactly once (alongside the existing ephemeral-key / bootstrap-admin-cert warnings).
3. Else → do nothing (don't clobber existing users).

---

## Components and Interfaces

### 3.1 `crates/webuser` (new) — local web-user store

A small leaf crate (depends on `pw-errs`, `pw-backend`, `bcrypt`, `serde`):

```rust
pub struct WebUser { pub username: String, pub roles: Vec<String>, pub password_hash: String }

pub struct WebUserStore { backend: Arc<dyn Backend>, cost: u32 } // KV prefix "/web_users/"
impl WebUserStore {
    pub fn new(backend: Arc<dyn Backend>, cost: u32) -> Self;
    pub async fn verify(&self, username: &str, password: &str) -> Result<Option<Vec<String>>>; // roles on success
    pub async fn put(&self, username: &str, roles: Vec<String>, password: &str) -> Result<()>;  // hashes
    pub async fn set_password(&self, username: &str, password: &str) -> Result<()>;
    pub async fn set_roles(&self, username: &str, roles: Vec<String>) -> Result<()>;
    pub async fn delete(&self, username: &str) -> Result<()>;
    pub async fn list(&self) -> Result<Vec<WebUserView>>;  // username + roles only, never the hash
    pub async fn ensure_admin_bootstrap(&self, env_user: Option<(String,String)>) -> Result<Option<String>>; // returns generated pw to log
}
pub struct WebUserView { pub username: String, pub roles: Vec<String> }
```

- `verify` runs `bcrypt::verify` and is **constant-work on the miss path** where practical (hash a
  dummy when the user is absent) to avoid user-enumeration timing leaks.
- Username validation mirrors the role-name rule (non-empty, `[A-Za-z0-9_.-]`) to keep it safe as a
  KV key.
- `password_hash` is never serialized into any API response (`WebUserView` excludes it).

### 3.2 Browser web layer (`pw-webadmin`) — `WebState` + `web_app`

```rust
pub struct WebState {
    pub sessions: Arc<dyn SessionManager>,
    pub web_users: Arc<WebUserStore>,
    pub connectors: Arc<Vec<ConnectorInfo>>,     // OIDC, optional/empty
    pub login_ttl: Duration,
    pub cluster: String,
}
pub fn web_app(web: Arc<WebState>, console: Option<Router>) -> Router;
```

Routes (all public except the console subtree):

| Method & path | Purpose |
|---|---|
| `GET /web/login` | login page (HTML form posting to `/web/login`) |
| `POST /web/login` | verify local creds → issue session → 302 `/web/admin` |
| `GET /web/logout` / `POST /admin/v1/logout` | revoke session, clear cookie |
| `GET /web`, `/web/` | portal landing (existing behavior, migrated) |
| `GET /web/sso/oidc/:name/login` · `/callback` | optional OIDC (3.11) |
| `/web/admin/*`, `/admin/v1/*` | console assets + API (merged when enabled) |

`POST /web/login` parses a form body, calls `web_users.verify`, and on success
`sessions.issue(username, roles, traits, login_ttl, "local")`, setting `pathward_session`
(`HttpOnly; Secure; SameSite=Lax`) then redirecting to `/web/admin`.

### 3.3 Web-user management API (`pw-webadmin`)

New admin-gated endpoints (added to the console router, so they inherit the admin/CSRF middleware):

| Method & path | Purpose | Req |
|---|---|---|
| `GET /admin/v1/webusers` | list web users (username + roles) | 3 |
| `POST /admin/v1/webusers` | create `{username, roles, password}` | 3 |
| `PUT /admin/v1/webusers/:name` | update roles and/or reset password | 3 |
| `DELETE /admin/v1/webusers/:name` | delete | 3 |

All audited (`webuser.created/updated/deleted`), validated (no empty username/password, duplicate
create → 409), and never returning hashes.

### 3.4 Proxy ingress (`services/proxy`)

`serve`/`dispatch` take `web: Option<axum::Router>`; the Web ALPN arm calls `bridge_web(stream,
router)` (the generalized bridge). `web.rs` loses `handle`/`LOGIN_HTML`/`OidcConnector` (the latter
moves to the web layer); its tests migrate to drive `web_app`.

### 3.5 Dashboard health (`pw-webadmin`)

```rust
#[async_trait] pub trait HealthSource: Send + Sync {
    async fn report(&self) -> HealthReport; // { auth_healthy, proxy_healthy, details }
}
```

`AdminState` gains `health: Arc<dyn HealthSource>`. `overview` reads it instead of returning hardcoded
`true`. The concrete source aggregates the existing debug `HealthCheck`s (and a relay-pool /
backend-reachability probe), mapping failures to `auth_healthy`/`proxy_healthy=false`; an errored
probe yields an explicit unknown state in the DTO.

### 3.6 SSO connectors populated (`pathward-server`)

A connector loader builds `Vec<ConnectorInfo>` from configuration (3.11's `SsoConnectorConfig`) and
injects it into both `WebState` (login) and `AdminState` (connectors view). Until OIDC is enabled the
list is empty and the view shows its empty state — no behavior change, just real wiring instead of
`Vec::new()`.

### 3.7 Lock listing + UI

- `pw_locks::LockStore` gains `async fn list(&self) -> Result<Vec<Lock>>` (range scan over the lock
  prefix). `BackendLockStore` implements it; other impls too.
- `GET /admin/v1/locks` returns the active locks; the existing create/delete stay.
- SPA gains a **Locks** nav entry + view (list + create/delete form).

### 3.8 SCIM user/group mutations

- `POST/DELETE /admin/v1/users`, `POST/DELETE /admin/v1/groups`, and a group role-binding edit,
  implemented as audited wrappers over the SCIM-backed KV store using `pw_scim::{ScimUser,
  UserGroup}` (validation via those types; no partial write).
- SPA users/groups view gains create/delete + binding-edit controls. The view labels **SCIM users**
  and **local web users** (3.3) as distinct sections.

### 3.9 Cluster-wide dynamic RBAC

The shared `DynamicChecker` (role store's `checker()`) is already the orchestrator's `rbac` (from the
prior review fix) — the orchestrator is currently the only production RBAC consumer. This design
makes the shared checker **cluster-authoritative**:

- `AuthState` gains `checker: Arc<dyn Checker>`, wired in `main.rs` from the same `BackendRoleStore`.
- The app-access decision at app-scoped cert issuance is routed through `checker.check_app_access`
  (the second concrete consumer), so a role edit affects app access, not just Pathways.
- No production path constructs a standalone `RoleChecker`; a regression test asserts a store role
  edit flips both a Pathway and a non-Pathway decision live.

> **Risk (low/medium):** adding RBAC enforcement at app issuance could deny access that previously
> passed unchecked. Mitigation: seed the default operator role catalog to grant the prior-effective
> app access, and gate the new enforcement behind the same role store so it's adjustable at runtime.

### 3.10 Config view fidelity (`pw-config` + `pw-webadmin`)

- `ConfigView` gains `mutability: BTreeMap<String, bool>` (each known field path → runtime-mutable?),
  derived from `RUNTIME_MUTABLE_PATHS`, in addition to the existing list.
- `env_effective_root` is extended to capture the remaining env-derived fields so env-only
  deployments present a complete effective config (secrets still redacted).

### 3.11 Optional OIDC SSO (nice-to-have)

- New `SsoConnectorConfig` in `pw-config` (`name, issuer, client_id, client_secret, redirect_uri,
  scopes, username_claim, claim_key, claim_mappings`), under a new `sso:` config section.
- A loader resolves endpoints (explicit or via OIDC discovery) into the web layer's connector type
  and into `ConnectorInfo` (secret-free) for the view.
- `state`/`nonce`: a `LoginStateStore` over `Backend` (`/login_state/<state>`, short TTL) generates,
  stores, and single-use-verifies them on callback; the callback issues a session from mapped claims.
- Fully behind configuration; absent config → no SSO routes effect, empty connectors view.

### 3.12 Frontend (canonical bundle)

- Delete the stub `ui/src`; the hand-written `ui/dist` (`index.html`, `app.js`, `app.css`) is the
  source of truth. `ui/README.md` corrected to describe the bundle and the (optional) lint/format
  workflow — no false "compiled from Svelte" claim.
- Add the **Web users** and **Locks** views + nav entries; wire SCIM mutation controls; add the
  per-field config mutability rendering; surface the new metrics.
- Add lightweight JS tests (a small runner, e.g. `node --test` to avoid a heavy toolchain) for the
  API client (CSRF header, 401→login, 403→insufficient-privileges) and key view logic; add a `test`
  script to `ui/package.json`.
- CI: a check that the bundle is well-formed (e.g. lint/format + the Rust embed test) replaces the
  unmet "rebuild from Svelte" claim.

---

## Data Models

```rust
// 3.1 web users (persisted at /web_users/<username>)
struct WebUser { username: String, roles: Vec<String>, password_hash: String } // hash never leaves the process
struct WebUserView { username: String, roles: Vec<String> }

// 3.3 API
struct CreateWebUser { username: String, roles: Vec<String>, password: String }
struct UpdateWebUser { roles: Option<Vec<String>>, password: Option<String> }

// 3.5 health
struct HealthReport { auth_healthy: Option<bool>, proxy_healthy: Option<bool>, details: Vec<String> } // None = unknown

// 3.7 locks
struct LockDto { target: String, reason: String, expires_at_unix: Option<u64> }

// 3.10 config
struct ConfigView { effective: Value, runtime_mutable_paths: Vec<String>,
                    mutability: BTreeMap<String, bool>, pending_restart: Vec<String> }

// 3.11 OIDC config (new sso: section)
struct SsoConnectorConfig { name, issuer, client_id, client_secret, redirect_uri, scopes,
                            username_claim, claim_key, claim_mappings: Vec<ClaimMapping> }
struct LoginState { state: String, nonce: String, connector: String } // /login_state/<state>, TTL
```

Persisted keys: `/web_users/<username>` → `WebUser`; `/login_state/<state>` → `LoginState` (TTL);
existing `/scim_users/`, `/usergroups/`, lock prefix, `/roles/`, `/config/overlay/` unchanged.

---

## Error Handling

- **Login:** invalid creds → `401` + login page error state; never reveal whether the username
  exists (uniform error, constant-work verify). Session issuance failure → `503`.
- **Bootstrap:** a backend error creating the admin user is fatal at startup (fail fast) rather than
  silently leaving the cluster loginless.
- **Web-user / SCIM / lock mutations:** validation → `400` (no partial write); duplicate create →
  `409`; admin gate → `403`; CSRF mismatch → `403`; missing session → `401`.
- **Health:** an unavailable probe yields `None` (unknown) in `HealthReport`, surfaced explicitly —
  never reported as healthy.
- **RBAC:** unchanged deny-by-default; a denied app-access decision returns the existing access-denied
  status.
- **No panics:** all handlers return `Result`; honors the `unwrap`/`expect`/`panic` bans and the
  no-panic gate. Secrets (password hashes, client secrets, join tokens, session material) never
  appear in responses or logs (the bootstrap-generated password is the one deliberate one-time log).

---

## Testing Strategy

TDD per the workspace cadence (RED → GREEN → clippy) for every crate/module.

- **webuser:** `verify` accepts the right password and rejects wrong/unknown; `put`/`set_password`/
  `set_roles`/`delete`/`list` round-trip; hashes never appear in `WebUserView`; bootstrap creates an
  admin only when appropriate and never clobbers existing users; username validation rejects unsafe
  keys.
- **login (web layer):** `POST /web/login` with valid creds issues a session whose token
  `SessionManager::validate` accepts and sets the cookie; invalid creds → 401, no cookie; the
  placeholder `={username}` cookie is gone; migrated `web.rs` tests (login page, portal, 404, OIDC
  redirect) stay green against the Axum handlers.
- **web-user API:** create/update/delete/list admin-gated, audited, validated; duplicate → 409;
  no hash in responses.
- **end-to-end:** seed admin web user → login → call a gated `/admin/v1` route → 200 + csrf set;
  logout/lock/delete → subsequent call 401.
- **health:** a failing wired check flips the flag; an errored probe yields unknown, not healthy.
- **locks:** `LockStore::list` reflects create/delete; endpoint admin-gated.
- **scim mutations:** create/delete user/group + binding edit apply and reflect; validation no-partial.
- **RBAC cluster-wide:** a store role edit flips both a Pathway and an app-access decision live;
  no production `RoleChecker` construction remains.
- **config:** per-field mutability map correct; env-only effective config is complete; secrets
  redacted.
- **metrics:** new series present in snapshot + Prometheus and consistent with enumeration.
- **proxy ingress:** `bridge_web` routes `/web/login`, `/web/admin`, and `/admin/v1` correctly;
  non-existent paths 404; with `web=None` a 503 page is served.
- **frontend:** JS tests for the API client (CSRF/401/403) and view logic; rust-embed asset tests
  cover the canonical bundle incl. the new views.
- **security:** every `/admin/v1` and web-user route rejects non-admin/unauthenticated; no response
  contains a known secret marker; bootstrap password appears only in the one intended log line.

---

## Key Design Decisions & Rationale

1. **Local web users are the required login path.** A self-contained console must be loginable with
   no CLI cert and no IdP. bcrypt + the existing `SessionManager` deliver this with no new deps.
   Passwords are scoped strictly to console access, separate from cert/machine identity.
2. **No internal OIDC server.** The cluster CA + login tokens + local web users are pathwarden's
   identity sources; an embedded OIDC provider would be redundant and wouldn't solve bootstrap. OIDC
   stays a consumed, optional federation.
3. **Unify the web layer into one Axum app.** Removes the bespoke responder's limitations (no body
   handling, single path), gives login handlers first-class access to shared state, and means one
   code path. Reuses the proven oneshot bridge; login is always served, console merged when enabled.
4. **Canonical vanilla bundle.** The hand-written `ui/dist` already works and is tiny; maintaining a
   parallel Svelte source that compiled to something else was the actual defect. One artifact, honest
   README, lightweight JS tests.
5. **One cluster-authoritative checker.** The shared `DynamicChecker` already governs Pathways;
   threading it into `AuthState` and the app-access decision makes role edits matter cluster-wide
   without a second catalog.
6. **Bootstrap fails fast, logs the generated password once.** An un-loginable cluster is worse than
   a visible one-time secret in the operator's startup log, consistent with existing bootstrap
   warnings.

## Risks & Mitigations (summary)

| Risk | Severity | Mitigation |
|---|---|---|
| Retiring the bespoke responder on the public ingress | Medium | Reuse the tested oneshot bridge; migrate existing web tests first, behaviorally unchanged |
| Passwords in a passwordless system | Medium | Scoped to console login only; bcrypt; never logged/returned except the one-time bootstrap password; constant-work verify |
| New RBAC enforcement at app issuance denies prior access | Low/Med | Seed default roles to preserve prior-effective access; adjustable at runtime via the role store |
| OIDC discovery / connector config complexity | Low | Optional + deferrable; explicit-endpoints path avoids live discovery |
| Bootstrap password exposure in logs | Low | One-time, only when no credentials configured; documented; operator rotates immediately |
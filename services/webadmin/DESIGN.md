# webadmin — Design

## Purpose
The webadmin service (`pw-webadmin`) is pathwarden's browser-facing control plane: the unified web
layer that authenticates operators and serves the admin console. It is **not** a standalone server —
it is a pair of `axum::Router` builders, assembled once in `pathward-server` and served on the
**proxy's public ingress** (the proxy's `h2`/`http/1.1` ALPN path bridges to this app), so it speaks
plain HTTP with TLS terminated by the proxy. It owns no business logic for RBAC, cluster state,
configuration, or session crypto — every handler is a thin projection over shared `Arc` handles into
the running auth- and proxy-side services (sessions, roles, relays, hosts, the Pathways orchestrator,
config, audit, locks, the KV backend) that all live in one binary.

It is split into two layers with distinct trust levels:

- **The web layer** (`web_app`, backed by `WebState`) is the always-on, public-facing surface: the
  login page, local-credential and OIDC SSO login, logout, and the post-login portal. It is what
  establishes a browser session in the first place, so it must work even when the console itself is
  disabled.
- **The console layer** (`console_app`, backed by `AdminState`) is the gated, data-bearing surface:
  the `/admin/v1/*` JSON API and the embedded single-page-app (SPA) under `/web/admin`. Every API
  route sits behind session + `admin`-role + CSRF middleware; the static SPA shell is public because
  it carries no cluster data.

The console is merged into the web app only when `admin_ui_enabled`. **Login always works**; the
console is additive. Identity for every gated request is resolved server-side from the session cookie
against the live `SessionManager` — never from a request body and never trusted from the SPA — so
logout, lockout, and web-user deletion take effect immediately.

## Public API / Endpoints

### Web layer — `web_app(web: Arc<WebState>, console: Option<Router>)`
The unified browser app (`src/web.rs`). Always serves the public auth/portal routes; `merge`s the
console subtree when `console` is `Some` (i.e. `admin_ui_enabled`). Browser-hardening headers
(`security_headers`) are applied to the whole app.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| GET | `/web/login` | public | Serve the SPA login document. An HTML `200` is not an authenticated API result. |
| POST | `/web/auth/login` | public | Verify JSON local credentials, throttle failed attempts, issue a real `SessionManager` session, set the `HttpOnly; Secure; SameSite=Lax` cookies, and return `204`. |
| POST | `/web/auth/logout` | session | Revoke the current server-side session, clear the cookies, and return `204`. POST-only so link prefetch cannot trigger it. |
| GET | `/web/sso/:name/login` | public | Start SSO: mint a single-use transaction, then redirect to the IdP. Unknown connector → 404. |
| GET/POST | `/web/sso/:name/callback` | public | Verify and consume the transaction, complete SSO, issue a session, and redirect to `/web/admin`. Bad/expired state → 403. |
| GET | `/web` , `/web/` | public | Serve the SPA portal document. |

The SPA's explicit backend actions use `/web/auth/*`; `/web/login` is an asset route, not a
form-post endpoint. Local login returns `204` rather than a redirect; the SPA then bootstraps
`GET /admin/v1/session`. The console API is mounted only when the restored `proxy.admin_ui_enabled`
setting is true. `PATHWARD_PROXY_ADMIN_UI_ENABLED` overrides YAML in the startup base;
accepted staged patches are then restored over that base before router assembly.
`GET /web/admin` may serve the public SPA shell, but every data-bearing `/admin/v1/*` route still
requires a live admin session.

SSO callbacks share the session issuance path, stamp a `username` trait, and redirect to
`/web/admin`. A session-establishment failure returns an error and never creates a partial login.

#### WebState (shared state — `src/web.rs`)
The state injected into the web-layer handlers. All handles are shared (`Arc`) with the running
services; it carries no secrets in its view-facing parts.
- `sessions: Arc<dyn SessionManager>` — issues/validates/revokes browser sessions (`pw_websession`).
- `web_users: Arc<pw_webuser::WebUserStore>` — local console-login accounts (verify credentials);
  shared with `AdminState.web_users` so management and login agree.
- `connectors: Arc<Vec<ConnectorInfo>>` — secret-free SSO connector projections, used to render the
  login page links; empty when no SSO is configured.
- `oidc: Arc<Vec<OidcConnector>>` — the full OIDC connectors (with secrets/endpoints) that actually
  drive the flow; empty when no SSO.
- `login_state: Arc<LoginStateStore>` — single-use OIDC `state`/`nonce` store (backed by the KV).
- `login_rate: Arc<pw_join::RateLimiter>` — per-username throttle on failed local logins; resets on
  success so a correct login is never blocked.
- `login_ttl: Duration` — TTL stamped on issued sessions.
- `cluster: String` — cluster name.

### Console layer — `router(state)` / `console_app(state)` under `/admin/v1/*`
All routes are registered in `router(state)` (`src/lib.rs`), behind the `require_admin` middleware
layer. `console_app` additionally `merge`s the embedded SPA (`console_router`) and applies
`security_headers`. Handlers live in `src/handlers.rs` and return `Result<Json<T>, AdminError>`.
Every mutation (`POST`/`PUT`/`DELETE`) is admin-gated, CSRF-protected, validated, audited with the
acting admin, and never partially applies. Reads are secret-free projections.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/admin/v1/session` | Whoami (`username`, `roles`, `is_admin`) **and CSRF bootstrap**: sets the non-`HttpOnly`, `SameSite=Strict` `csrf` cookie (value = session id) the SPA echoes on mutations. The one GET not CSRF-gated. |
| POST | `/admin/v1/logout` | Revoke the caller's session; emit `session.end`. |
| GET | `/admin/v1/overview` | Dashboard counts (relays, hosts, pathways-by-status, connectors) plus live `auth_healthy`/`proxy_healthy` (`Option<bool>`, null = unknown) + health detail strings. |
| GET | `/admin/v1/relays` | List connected relays (id, kind `cluster_node`/`pathway`, connected-at). |
| GET | `/admin/v1/hosts` | List Pathways host agents (`HostInfo`). |
| POST | `/admin/v1/pathways` | Atomically admit and provision a Pathway; requires `Idempotency-Key`. |
| GET | `/admin/v1/pathways` | List all Pathways (`[]` if Pathways disabled). |
| GET | `/admin/v1/pathways/:id` | Fetch one Pathway; 404 if Pathways disabled. |
| DELETE | `/admin/v1/pathways/:id` | Admin-terminate a Pathway (`admin_terminate`); requires a client-supplied `Idempotency-Key` and emits `pathway.admin_terminated`. |
| GET | `/admin/v1/connectors` | List secret-free SSO `ConnectorInfo`. |
| GET | `/admin/v1/roles` | List roles with origin (`builtin`/`config`/`editable`) and `editable` flag. |
| POST | `/admin/v1/roles` | Create an editable role; duplicate name → 409; emit `role.created`. |
| GET | `/admin/v1/roles/:name` | Fetch one role; 404 if absent. |
| PUT | `/admin/v1/roles/:name` | Update an editable role; non-editable → 400, absent → 404; emit `role.updated`. |
| DELETE | `/admin/v1/roles/:name` | Delete a role; emit `role.deleted`. |
| GET | `/admin/v1/users` | List SCIM users (typed `ScimUser` projection). |
| POST | `/admin/v1/users` | Create a SCIM user; validate name, reject existing key (409); emit `scim.user.created`. |
| DELETE | `/admin/v1/users/:name` | Delete a SCIM user; emit `scim.user.deleted`. |
| GET | `/admin/v1/groups` | List SCIM groups (`UserGroup`). |
| POST | `/admin/v1/groups` | Create a SCIM group; validate name, reject existing (409); emit `scim.group.created`. |
| DELETE | `/admin/v1/groups/:name` | Delete a SCIM group; emit `scim.group.deleted`. |
| PUT | `/admin/v1/groups/:name/binding` | Set the roles a group grants its members (persisted to `/group_bindings/<group>`, read live by auth at issuance); unknown roles are warned, not rejected; emit `scim.group.binding`. |
| GET | `/admin/v1/webusers` | List local web-login users (`WebUserView`, no hash). |
| POST | `/admin/v1/webusers` | Create a local web user; duplicate → 409; emit `webuser.created`. |
| PUT | `/admin/v1/webusers/:name` | Update a web user's roles and/or password; absent → 404; emit `webuser.updated`. |
| DELETE | `/admin/v1/webusers/:name` | Delete a web user **and revoke all their live sessions**; emit `webuser.deleted`. |
| GET | `/admin/v1/config` | Effective (redacted) config + per-field mutability map + runtime-mutable path list + pending-restart paths. |
| PUT | `/admin/v1/config` | Apply a `ConfigPatch`; outcome `applied_live` or `staged_pending_restart`; invalid path → 400; emit `config.changed`. |
| GET | `/admin/v1/metrics` | The metrics snapshot (same `build_snapshot` as `/overview` and the debug `/metrics`). |
| GET | `/admin/v1/audit` | Search audit events by optional `kind` + `limit` (default 100). |
| GET | `/admin/v1/locks` | List active locks (target, reason, optional expiry). |
| POST | `/admin/v1/locks` | Create a lock; empty target → 400; emit `lock.created`. |
| DELETE | `/admin/v1/locks/:target` | Delete a lock; emit `lock.deleted`. |

SPA assets (via `console_router`, `src/assets.rs`): `GET /web/admin` and `GET /web/admin/*` serve the
rust-embedded `ui/dist`, with SPA fallback to `index.html` for unknown client routes.

#### AdminState (shared state — `src/state.rs`)
The `Arc`-wrapped state injected into every console handler. It spans proxy-side state (relays, hosts)
and auth-side state (sessions, roles, orchestrator, config, audit, locks, KV) because both run in one
binary. Fields:
- `sessions: Arc<dyn SessionManager>` — validate the session cookie; revoke on logout/web-user delete
  (`pw_websession`).
- `checker: Arc<dyn Checker>` — RBAC checker handle (`pw_rbac`).
- `roles: Arc<dyn RoleStore>` — role list/get/put/delete with origin/editability (`pw_rbac`).
- `relays: Arc<RelayPool>` — live relay/pathway tunnel pool for listing + counts (`pw_tunnel`).
- `hosts: Arc<HostRegistry>` — Pathways host-agent registry (`pw_pathways_remote`).
- `pathways: Option<Arc<Orchestrator>>` — the Pathways orchestrator; `None` makes pathway reads
  return `[]`/404 and disables admin-terminate (`pw_pathways_svc`).
- `connectors: Arc<Vec<ConnectorInfo>>` — secret-free SSO projections for the connectors view.
- `config: Arc<ConfigHandle>` — redacted config read, per-field mutability, live/staged apply
  (`pw_config`).
- `metrics: Arc<Metrics>` — counters assembled into the snapshot (`pw_metrics`).
- `audit: Arc<dyn Log>` — audit emit + search (`pw_audit`).
- `backend: Arc<dyn Backend>` — KV for SCIM users/groups, group bindings, health probe (`pw_backend`).
- `locks: Arc<dyn LockStore>` — lockout store list/create/delete (`pw_locks`).
- `web_users: Arc<pw_webuser::WebUserStore>` — local console-login accounts (shared with `WebState`).
- `health: Arc<dyn HealthSource>` — live service-health source for the overview.
- `cluster: String` — cluster name.

`ConnectorInfo` (also in `src/state.rs`) is the secret-free SSO projection: `name`, `issuer`,
`scopes`, `username_claim`, `claim_key`, `login_path`, `callback_path` — never the client secret.

## Architecture & Implementation

The service is a thin HTTP composition layer. It exposes two router builders and a small set of
support modules, with no port binding of its own (the proxy ingress drives the app).

### Two router builders, one merge point
- `router(state)` builds the bare `/admin/v1` API and applies `require_admin` via
  `from_fn_with_state`.
- `console_app(state)` = `router(state)` + `console_router()` (the SPA) + the `security_headers`
  layer. This is the "console subtree".
- `web_app(web, console)` builds the public login/portal/SSO routes and `merge`s `console` when it is
  `Some`. When the admin UI is disabled, `console` is `None`: login still works, `/admin/v1/*` and
  `/web/admin` simply aren't mounted (a gated call then 404s rather than 401s — see
  `login_works_without_console_mounted`).

Because both `web_app` and `console_app` apply `security_headers`, every browser response carries a
single-origin CSP (`default-src 'self'; frame-ancestors 'none'`), `nosniff`, `X-Frame-Options: DENY`,
and `Referrer-Policy: same-origin` (`src/lib.rs::security_headers`).

### `auth.rs` — session + admin + CSRF middleware (`require_admin`)
Every `/admin/v1` request passes through `require_admin` (`src/auth.rs`):
1. **Session.** Read the `pathward_session` cookie; missing → 401. `sessions.validate(token)` →
   401 on failure. Validation is server-side, so a revoked session (logout, web-user delete) fails
   immediately.
2. **CSRF double-submit** (mutating methods only — POST/PUT/DELETE/PATCH): the `X-CSRF-Token` header
   must be non-empty and equal the `csrf` cookie; otherwise 403.
3. **Admin role.** Build a `Caller { identity, session_id }` from the validated session and require
   the `admin` role; otherwise 403. The SPA is never the gate.

The resolved `Caller` is inserted into request extensions for handlers (used as the audit actor and
the logout target). `GET /admin/v1/session` is the bootstrap: it is not CSRF-gated, and it sets the
`csrf` cookie (`SameSite=Strict`, value = the unguessable session id), which the SPA then echoes in
`X-CSRF-Token`. `SameSite=Strict` is the primary CSRF defense; the double-submit is defense in depth.

### `handlers.rs` — projections and audited mutations
Handlers are plain axum functions over `AdminState`. Patterns worth noting:
- **Secret-free reads.** `get_config` returns `config.redacted_value()` (the join token shows as
  `***`); `connectors` returns `ConnectorInfo` (no secret); `list_webusers` returns `WebUserView`
  (no hash). The `no_endpoint_leaks_secrets` test asserts none of these leak markers.
- **Per-field config mutability.** `get_config` walks the redacted config's leaf paths
  (`leaf_paths`) and annotates each with `pw_config::is_runtime_mutable`, alongside the global
  `RUNTIME_MUTABLE_PATHS` list and the `pending_restart` paths — so the SPA can render which fields
  apply live vs. require a restart. `put_config` applies a `ConfigPatch` and reports
  `applied_live` vs `staged_pending_restart`.
- **Create-vs-overwrite safety.** SCIM create paths call `ensure_absent` (a missing key is `NotFound`,
  an existing key is 409) so create is never a silent overwrite; role/web-user create likewise return
  409 on an existing name. Names are validated (`validate_scim_name`: non-empty, `[A-Za-z0-9_.@-]`) so
  they're safe as backend keys.
- **One snapshot source.** `build_snapshot` assembles relay kinds, host utilization, pathway
  statuses, and connector count into a `MetricsSnapshot`; `/overview`, `/metrics`, and the
  `AdminMetricsSource` (the debug `/metrics` endpoint) all read it, so every surface is consistent.
  Host/usage read failures propagate rather than fabricating zero utilization or healthy metrics.
- **Mandatory Pathway audit.** Admission and final ownership transitions use the mandatory
  audit boundary. Publication outage may stage restrictive cleanup, but cannot grant capacity
  or silently release an uncertain reservation.
- **Immediate-effect deletes.** `delete_webuser` also calls `sessions.revoke_all(name)` so a deleted
  user's live sessions end at once.

### `web.rs` — local login + SSO callback
`login_submit` throttles per username (`login_rate`), verifies against `WebUserStore`, and on success
issues a real `SessionManager` session (the same session type the console middleware validates) — not
a placeholder cookie. The SSO callback consumes the single-use state, runs the connector's
`handle_callback`, and issues a session the same way. Both end in `issue_session_redirect` →
`HttpOnly; Secure; SameSite=Lax` cookie + 302 to `/web/admin`. Failures render the login page with an
error and the appropriate status (401 invalid creds, 429 throttled, 503 session failure, 403 bad SSO
state), never a partial login.

### `sso.rs` — OIDC federation
`OidcConnector` drives the authorization-code flow over `pw_sso::oidc`: `login_redirect` builds the
IdP authorization URL; `handle_callback(code, expected_nonce)` exchanges the code, fetches JWKS,
verifies the ID token (issuer + client-id audience), **binds the token to the login by checking the
nonce**, extracts `username_claim`, and maps claims→roles (`claims_to_traits` + `map_roles`). The
client secret never leaves the process; `info()` produces the secret-free `ConnectorInfo`.

`build_connectors(cfg)` materializes connectors from config: it uses explicit endpoints when all
three (authorization/token/JWKS) are present, otherwise falls back to OIDC discovery **bounded by a
5s timeout**. A connector whose endpoints can't be resolved (discovery error or timeout) is logged
and **skipped** — a single bad IdP must not break login or startup for the rest.

`LoginStateStore` persists single-use `(state, nonce)` pairs in the KV backend (key
`/login_state/<state>`, TTL-bounded). `create` mints random 128-bit tokens; `consume` reads, deletes
(so replay is rejected), and returns `(nonce, connector)` — `None` for unknown/expired state.

### `health.rs` — live overview health
`HealthSource::report` yields a `HealthReport { auth_healthy, proxy_healthy: Option<bool>, details }`.
`None` means "unknown" (the probe errored) — surfaced explicitly, **never coerced to healthy**. The
default `BackendHealth` gauges auth health by backend reachability (a cheap probe: even a `NotFound`
on a sentinel key proves the store answered; any other error marks auth unhealthy and records a
detail). `proxy_healthy` is `Some(true)` because this code only runs while the proxy is serving.

### `assets.rs` — embedded SPA
The SvelteKit adapter-static output in `ui/build` is embedded by `rust-embed`. The single
executable serves login, portal and admin routes under `/web`, with `index.html` fallback.
Content-hashed `_app/immutable/*` assets are cached as immutable; the entry document is
served `no-cache`. Build-time commands are `npm run check` and `npm run build`.

Pathway mutations carry client operation keys, and generation identifiers remain strings.
The shared table renderer passes snippet parameters intact: scalar status values must not
be spread into objects. Browser smoke verified the Ready badge and acknowledged termination.

### `error.rs` — uniform error mapping
`AdminError(pw_errs::Error)` implements `IntoResponse`, rendering `Error::http_status`
(400/401/403/404/409/503/500) with a `{ "error": msg }` JSON body. `AdminResult<T>` is the handler
result alias. `From<Error>` lets handlers use `?` over the domain crates.

## Data / Control Flow

```
                         proxy public ingress (TLS terminated)
                          h2 / http/1.1  ──>  web_app(WebState, console?)
                                                 │ security_headers (CSP, nosniff, …)
        ┌────────────────────────────────────────┼───────────────────────────────────────┐
   /web/login (GET SPA)      /web/auth/* + SSO       /web /web/      merged console (admin_ui_enabled)
        │                       │                    │                       │
   SPA document              POST /web/auth/login   portal           ┌─────────┴──────────┐
                            → 204 + Set-Cookie                       /web/admin/*      /admin/v1/*
                            logout → 204                            (rust-embed SPA,   (require_admin)
                            SSO: 302 IdP                             SPA fallback)          │
                                                                      1. session cookie →
                                                                      sessions.validate
                                                                   2. CSRF (mutations)
                                                                   3. admin role
                                                                      → Caller in ext
                                                                         │
                                                                     handler over AdminState
                                                                     (project / mutate+audit)
```

End-to-end (operator reaches the console):
1. **Login.** Browser GETs `/web/login` for the SPA; the SPA POSTs JSON credentials to
   `/web/auth/login`. `web_app` throttles and verifies against `WebUserStore`, then
   `sessions.issue` mints a session → `pathward_session` cookie and returns `204`. (Or the SSO
   links redirect to the IdP and back through `/web/sso/:name/callback`.)
2. **SPA boot.** The browser loads the embedded SPA from `/web/admin`, then calls
   `GET /admin/v1/session`. `require_admin` validates the cookie + admin role; the handler returns
   whoami and sets the `csrf` cookie the SPA reads.
3. **Reads & mutations.** The SPA fetches `/admin/v1/overview` (polled), `/relays`, `/roles`, etc.
   Mutations send the `X-CSRF-Token` header; `require_admin` enforces session + CSRF + admin, the
   handler validates, applies (never partially), and audits with the acting admin.
4. **Logout / revocation.** `POST /web/auth/logout` (or web-user deletion) revokes the session
   server-side; the next gated call fails validation → 401, and the SPA routes back to `/web/login`.

## Key Design Decisions & Rationale
- **Login always works; the console is additive.** `web_app` serves login/SSO unconditionally and
  merges the console only when `admin_ui_enabled`. Disabling it removes the authenticated admin API,
  not the login routes. The public SPA shell can still be served at admin-looking paths; HTML `200`
  is not proof that authenticated admin data is available.
- **Server-side session resolution, never the SPA.** `require_admin` resolves the cookie against the
  live `SessionManager` and re-checks the `admin` role on every request. The SPA is never the
  security boundary, so logout, lockout, and web-user deletion take effect immediately — proven by
  `all_routes_reject_non_admin_and_unauthenticated` and `end_to_end_login_then_authorized_console_call`.
- **Real sessions for local login.** Local login issues an actual `SessionManager` session — the same
  type the console validates — rather than a placeholder identity cookie, so one session model governs
  both auth methods and revocation is uniform.
- **CSRF: SameSite=Strict primary, double-submit defense in depth.** The `csrf` cookie is
  session-bound and `SameSite=Strict`; mutations additionally require a matching `X-CSRF-Token`
  header. The unguessable session id doubles as the token, so no separate token store is needed.
- **Secret-free projections everywhere.** Config is redacted, connectors are `ConnectorInfo`, web
  users are `WebUserView`. The connector secret never leaves the process; `no_endpoint_leaks_secrets`
  guards regressions across every read endpoint.
- **Validate, audit, and never partially apply.** Mutations validate up front (name charset,
  duplicate/absent checks, lock target), emit an actor-tagged audit event, and avoid silent
  overwrites (`ensure_absent`/409). Deletes that affect access (web user) also revoke live sessions.
- **One metrics snapshot.** `/overview`, `/metrics`, and the debug `/metrics` all read
  `build_snapshot`, so the dashboard, the API, and ops tooling can never disagree.
- **Explicit "unknown" health.** A failed health probe yields `None`, surfaced as null — never
  coerced to healthy — so the dashboard can't mask a degraded auth backend.
- **Single-use OIDC state/nonce, skip-on-failure connectors.** State/nonce are minted at login and
  consumed (delete-on-read) at callback, and the nonce is verified inside the ID token — closing
  replay and token-injection. A connector that fails endpoint resolution (bounded by a 5s timeout) is
  skipped, so one misconfigured IdP can't break login or stall startup.
- **Embedded SPA, single binary.** `rust-embed` bakes `ui/build` into the executable with SPA
  fallback, so the console ships with no Node toolchain and no external web server; the shell is
  public because it carries no cluster data.
- **Plain HTTP, fronted by the proxy.** Like the auth service, webadmin does no TLS itself and binds
  no port — the proxy terminates TLS on the public ingress and bridges browser traffic here. This
  keeps the layer simple and unit-testable via `tower::ServiceExt::oneshot`.

## Dependencies
Internal pw-* crates: `pw-errs` (`Error`/`Result`, HTTP-status mapping), `pw-identity` (`Identity`,
`Traits`), `pw-rbac` (`Checker`, `RoleStore`, `Role`/`StoredRole`/`Rule`/`RoleOrigin`), `pw-tunnel`
(`RelayPool`, `RelayKind`), `pw-pathways` (`ComputeStatus`), `pw-pathways-remote` (`HostRegistry`,
`HostInfo`), `pw-pathways-svc` (`Orchestrator`, `Pathway`), `pw-config` (`ConfigHandle`,
`ConfigPatch`, `ApplyOutcome`, runtime-mutability helpers), `pw-metrics` (`Metrics`,
`MetricsSnapshot`, `MetricsSource`, `HostUtil`/`PathwayMetric`), `pw-audit` (`Log`, `AuditEvent`,
`events`), `pw-websession` (`SessionManager`, `Session`), `pw-backend` (`Backend`, `Item`),
`pw-locks` (`LockStore`, `Lock`), `pw-scim` (`ScimUser`, `UserGroup`), `pw-webuser` (`WebUserStore`,
`WebUserView`), `pw-sso` (`oidc` flow, `ClaimMapping`, `map_roles`), `pw-join` (`RateLimiter`).
External: `axum` 0.7 (routers/handlers/middleware), `http` (status/headers/cookies), `tokio`
(async + the discovery timeout), `async-trait` (the `HealthSource`/`MetricsSource` traits),
`serde`/`serde_json` (DTOs, KV (de)serialization), `rust-embed` 8 (embed `ui/dist`), `ring` (random
state/nonce), `hex` (token encoding), `tracing`. Dev: `tower` (`oneshot` for router tests).
Lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`,
`#![forbid(unsafe_code)]`.

## Testing
Console API tests live in `src/tests.rs` (`#[cfg(test)]`), driving the real `router`/`console_app`/
`web_app` over a mock `AdminState` via `tower::ServiceExt::oneshot` — no port binding. The fixture
wires in-memory implementations (`MemoryBackend`, `BackendRoleStore`, `BackendLockStore`,
`BufferLog`, `Metrics`, `RelayPool`, `HostRegistry`, `ConfigHandle` over a YAML root, `WebUserStore`,
`BackendHealth`) and a stateful `StubSessions` (issue/validate/revoke/revoke_all, pre-seeded with an
`admin` and a `viewer` token). A `call` helper issues requests with selectable session token and a
matching CSRF cookie+header pair.

Coverage includes:
- **Middleware/security:** missing/invalid session → 401; non-admin → 403; admin GET succeeds;
  `/session` sets the `SameSite=Strict` session-bound `csrf` cookie; a mutation without CSRF → 403;
  the table-driven `all_routes_reject_non_admin_and_unauthenticated` (every route 401 unauth / 403
  non-admin); `no_endpoint_leaks_secrets` (config token, web-user password/hash never leak);
  `mutations_are_audited_with_actor`.
- **Reads:** empty relays/hosts; overview zero-counts and the degraded/unknown-health variant
  (`overview_reflects_degraded_and_unknown_health` asserting null ≠ healthy); connectors never expose
  a secret; pathways `[]` when disabled; SCIM users projected to typed `userName`; config view redacts
  the join token and annotates per-field mutability; roles list includes non-editable builtins.
- **Mutations:** role create/update/delete lifecycle with 409-on-duplicate, 409 shadowing a builtin,
  and audit; SCIM user/group create/delete + group binding persistence (and bad-name → 400);
  web-user create/list/update/delete with hash never listed, duplicate → 409, validation → 400, and
  session revocation on delete; `config_put` applied-live subset and invalid-path → 400; lock
  create/list/delete with `locks.check` reflecting the change; `console_app_serves_public_spa_and_gates_api`
  (public SPA + hardening headers, but `/admin/v1` still 401); `logout_revokes_session`.
- **Unified web layer:** `login_valid_issues_session_cookie_and_redirects` (`HttpOnly; Secure;
  SameSite=Lax`, real issued token, no placeholder cookie); `login_invalid_is_401_with_no_cookie`;
  `login_throttles_repeated_failures` (429 after a tight limiter); `end_to_end_login_then_authorized_console_call`
  (login → gated call sets csrf → logout invalidates the token); `sso_login_redirects_and_callback_rejects_bad_state`
  (302 to the IdP, bad state → 403 with no IdP call, login page advertises the connector);
  `login_works_without_console_mounted` (`web_app(.., None)` still logs in, but `/admin/v1` 404s).

`src/sso.rs` has its own `#[cfg(test)]` module: `build_connectors` resolves explicit endpoints
without leaking the secret, `login_redirect` builds the authorization URL, and `LoginStateStore` is
single-use and rejects unknown/replayed state. `src/assets.rs` tests assert `index.html` is embedded,
the SPA serves at `/web/admin`, an unknown client route falls back to `index.html`, and a JS asset is
served with the right content type.

## Resources console & unified command cores (specs/resources-console)

The console groups infrastructure under a single **Resources** sidebar item: a summary page
(`GET /admin/v1/resources/summary` — counts of relays, connector agents, pathways, remote clusters)
plus four children — Relays, Connectors (connector *agents* / bots, `GET /admin/v1/connector_agents`),
Pathways, and Remote/Trusted clusters. The summary's relay count and the Relays page both reflect
**direct-cluster relays only** (`ClusterNode` kind); pathway tunnels are represented on the Pathways
page (status) and leaf tunnels on the Remote clusters page (tunnel online state), so the counts agree.
Creation flows: **Add Relay** (`POST /admin/v1/relays`) mints a
single-use, expiring node-join token and returns a generated relay YAML (token shown once, never in
the YAML); **Add Pathway** (`POST /admin/v1/pathways`) shapes a friendly form into the orchestrator's
`CreateReq`; the **Remote clusters** mint flow returns the enriched `{token, cluster_name, root_addr,
tunnel_addr}` so the UI assembles a full leaf-join config (Helm values + `pathwardctl federation join`).

Every operation that is also exposed by the CLI (roles, locks, audit, federation, relay provisioning)
delegates to `pw-adminops` so the two doors share one implementation; the handlers here keep only
authn/CSRF and DTO projection (e.g. the relay/remote-cluster `online` flag and `RoleDto`). Secrets are
never placed in a ConfigMap or in any generated YAML.

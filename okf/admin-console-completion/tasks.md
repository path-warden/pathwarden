---
type: "API Reference"
title: "Implementation Plan — Admin Console Completion"
description: "Sequenced to make the console loginable first (the blocker), then close backend holes, then wire clusterwide RBAC, config/metrics fidelity, and OIDC SSO (now in scope, not deferred"
resource: "admin-console-completion/tasks.md"
tags:
  - "admin"
  - "console"
  - "completion"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan — Admin Console Completion

> [!summary]
> Web-user management API (pw-webadmin) - Admin-gated CRUD under the console router (inherits admin/CSRF middleware).

Sequenced to make the console loginable first (the blocker), then close backend holes, then wire
cluster-wide RBAC, config/metrics fidelity, and **OIDC SSO (now in scope, not deferred)**, then
reconcile the frontend against the real endpoints, then final wiring + security tests. Each task
follows the workspace cadence: failing tests first (RED) → minimal implementation (GREEN) → `cargo
clippy` clean; no `unwrap`/`expect`/`panic` outside tests; `scripts/check-no-panic.sh` stays clean.
The console API/assets remain behind `admin_ui_enabled`; **login is always served**.

Requirement references point at `requirements.md`.

---

## Phase 1 — Local web-user login + unified web layer (Blocking)

- [x] 1. `crates/webuser` — local web-user store
  - New leaf crate (`pw-errs`, `pw-backend`, `bcrypt`, `serde`) with `WebUser`, `WebUserView`,
    `WebUserStore` over KV prefix `/web_users/`.
  - References: Requirement 1, 2, 3
  - [x] 1.1 Write failing tests: `put` hashes the password; `verify` accepts the right password,
    rejects wrong/unknown (constant-work on miss); hashes never appear in `WebUserView`; username
    validation rejects unsafe keys; `set_password`/`set_roles`/`delete`/`list` round-trip
  - [x] 1.2 Implement the store (bcrypt hash/verify at `BCRYPT_COST`); add the crate to the workspace
  - [x] 1.3 Write failing tests for `ensure_admin_bootstrap`: env user → upsert admin; no env + empty
    store → create admin with generated password (returned to caller for logging); no env + existing
    users → no-op; never clobber an unspecified user
  - [x] 1.4 Implement `ensure_admin_bootstrap`; clippy clean

- [x] 2. Unified Axum web layer in `pw-webadmin`
  - `WebState` + `web_app(Arc<WebState>, console: Option<Router>)` serving login/logout/portal
    always, console merged when present.
  - References: Requirement 1, 4
  - [x] 2.1 Define `WebState` (sessions, web_users, connectors, login_ttl, cluster) and a public
    login page handler (`GET /web/login`) + portal (`GET /web`, `/web/`)
  - [x] 2.2 Write failing tests for `POST /web/login`: valid creds → `SessionManager::issue` →
    `pathward_session` set to a token `validate` accepts + 302 `/web/admin`; invalid → 401 + error
    page, no cookie; assert no `={username}` placeholder remains
  - [x] 2.3 Implement `POST /web/login` and `GET /web/logout` (revoke + clear cookie); audited
  - [x] 2.4 Implement `web_app` merging the login routes with an optional console router; test that
    `/web/login` works with `console = None` and that `/admin/v1` is present+gated when `Some`

- [x] 3. Proxy ingress: serve the Axum web app, retire the bespoke responder
  - Generalize the oneshot bridge to all `/web/*` + `/admin/v1/*`; remove `handle`/`LOGIN_HTML`.
  - References: Requirement 4
  - [x] 3.1 `serve_web` now bridges the Web ALPN connection to the injected `web: Option<axum::Router>`
    (503 when `None`); the bespoke loop is gone
  - [x] 3.2 Replaced the bespoke `handle`/`Response`/HTML/`OidcConnector` with bridge tests (GET, POST
    body, None→503); login/portal/SSO behavior now lives in `pw-webadmin::web_app`; dropped the stale
    `pw-sso` proxy dep
  - [x] 3.3 Update `serve`/`dispatch` signatures (`console` → `web`) and all call sites; clippy clean

- [x] 4. Web-user management API (`pw-webadmin`)
  - Admin-gated CRUD under the console router (inherits admin/CSRF middleware).
  - References: Requirement 3
  - [x] 4.1 Handler tests: list (no hashes), create, update roles/password, delete — each admin-gated,
    CSRF-protected, audited; duplicate create → 409; empty username/password → 400; non-admin/unauth
    rejected
  - [x] 4.2 Implement `GET/POST /admin/v1/webusers` and `PUT/DELETE /admin/v1/webusers/:name`
    (delete also revokes the user's sessions); clippy clean

- [x] 5. Bootstrap wiring + end-to-end login test
  - References: Requirement 1, 2, 7
  - [x] 5.1 In `pathward-server`, build the `WebUserStore`, run `ensure_admin_bootstrap` (env →
    generated+logged-once), assemble `WebState`, build `web_app` (always) merging the console when
    enabled, and pass it to the proxy as `web`
  - [x] 5.2 End-to-end test (in webadmin): seed admin web user → `POST /web/login` → cookie authorizes
    a gated `/admin/v1` call → 200 + `csrf` set; logout → subsequent call 401; workspace builds clean

## Phase 2 — Console feature holes (health, locks, SCIM mutations)

- [x] 6. Real dashboard health
  - References: Requirement 8
  - [x] 6.1 Defined `HealthSource`/`HealthReport`; test that a degraded check flips the flag and an
    unknown probe surfaces as `null`, not healthy
  - [x] 6.2 Added `health` to `AdminState`; `overview` reads it; wired `BackendHealth` (backend
    reachability probe) in `main.rs`; clippy clean

- [x] 7. Lock listing + endpoint
  - References: Requirement 9
  - [x] 7.1 Added `LockStore::list()` (active-lock range scan); store test (create → appears; delete →
    gone)
  - [x] 7.2 Implemented `GET /admin/v1/locks` returning `LockDto`s; handler test (admin-gated,
    reflects create/delete); clippy clean

- [x] 8. SCIM user/group mutations
  - References: Requirement 10
  - [x] 8.1 Tests: create/delete SCIM user, create/delete group, set a group's role binding —
    admin-gated, audited, validated (no partial write)
  - [x] 8.2 Implemented `POST/DELETE /admin/v1/users`, `POST/DELETE /admin/v1/groups`, and
    `PUT /admin/v1/groups/:name/binding` (persisted to `/group_bindings/`; auth's `merge_group_roles`
    overlays it live at issuance); clippy clean

## Phase 3 — Cluster-wide dynamic RBAC

- [x] 9. Single cluster-authoritative checker
  - References: Requirement 11
  - [x] 9.1 Added `checker: Arc<dyn Checker>` to `AuthState`; wired in `main.rs` from the same
    `BackendRoleStore` the orchestrator uses (no production `RoleChecker` remains)
  - [x] 9.2 Routed the app-scoped cert-issuance access decision through `checker.check_app_access`,
    gated by opt-in `PATHWARD_RBAC_ENFORCE_APP` (default off) so existing access is preserved
  - [x] 9.3 Regression test: a store role edit flips the app-access decision live (Pathway live-edit
    already covered in pathways-svc); clippy clean

## Phase 4 — Config fidelity + deeper metrics

- [x] 10. Per-field config mutability + env completeness
  - References: Requirement 12
  - [x] 10.1 Added `mutability: BTreeMap<String,bool>` to the config view (every present leaf path →
    `pw_config::is_runtime_mutable`); test asserts a mutable and a restart-only field
  - [x] 10.2 `env_effective_root` now applies `PATHWARD_*` overrides through the real loader so the
    env-only effective config is complete; secrets stay redacted; clippy clean

- [x] 11. Expanded metrics
  - References: Requirement 13
  - [x] 11.1 Extended `MetricsSnapshot` + `to_prometheus` with `pathways_by_backend` and
    `relays_by_kind` (via `PathwayMetric`); tests for snapshot + Prometheus consistency
  - [x] 11.2 The admin `/metrics` endpoint returns the full snapshot incl. the new series; dashboard
    rendering of them lands with the frontend (Task 14.3); clippy clean

## Phase 5 — OIDC SSO federation (in scope)

- [x] 12. SSO connector configuration + loader
  - References: Requirement 14
  - [x] 12.1 Added `SsoConfig`/`SsoConnectorConfig`/`ClaimMappingConfig` + `sso:` section to
    `pw-config` (`deny_unknown_fields`); config-handle redaction blanks every connector's
    `client_secret`; parse + redaction tests
  - [x] 12.2 `build_connectors` resolves endpoints (explicit or OIDC discovery, skip+log on failure)
    and yields the full `OidcConnector` + secret-free `ConnectorInfo`; test asserts the secret never
    reaches the info
  - [x] 12.3 Injected connectors into both `WebState` (login flow) and `AdminState` (view) in
    `main.rs`; `/admin/v1/connectors` returns them; empty config → empty view

- [x] 13. OIDC login round-trip with state/nonce
  - References: Requirement 14
  - [x] 13.1 `LoginStateStore` over `Backend` (`/login_state/<state>`, TTL): generate, store,
    single-use verify+consume; tests (unknown/replayed state rejected)
  - [x] 13.2 Tests for `GET /web/sso/oidc/:name/login` (random state/nonce → IdP redirect) and
    `/callback` (bad state → 403 before any IdP call); login page advertises connectors
  - [x] 13.3 Implemented the OIDC login/callback handlers in `web_app` over `pw-sso` (callback verifies
    state, exchanges code, verifies ID-token nonce, maps claims → roles, issues session); clippy clean

## Phase 6 — Frontend (canonical bundle + new views + tests)

- [x] 14. Make `ui/dist` canonical and complete the views
  - References: Requirement 5
  - [x] 14.1 Deleted the stub `ui/src` (+ vite config); rewrote `ui/README.md` to describe the bundle
    as canonical (no "compiled from Svelte" claim)
  - [x] 14.2 Added **Web users** and **Locks** views + nav entries; SCIM user/group create/delete +
    role-binding controls in the users/groups view (labelled distinct from web users)
  - [x] 14.3 Per-field config mutability rendered; `pathways_by_backend`/`relays_by_kind` + health
    details surfaced on the dashboard; SSO links rendered on the login page from the connectors list
  - [x] 14.4 rust-embed asset tests pass for the updated bundle (incl. `util.js`); clippy clean

- [x] 15. Frontend tests
  - References: Requirement 6
  - [x] 15.1 Added `node --test` runner + `test` script to `ui/package.json`; pure helpers extracted to
    `util.js`
  - [x] 15.2 JS tests for the API client (CSRF header only on mutations + empty-token behavior, route
    fallback) and helpers (cookie parse, timestamp format) — 5 passing

## Phase 7 — Final wiring + security verification

- [x] 16. End-to-end wiring and cross-cutting security tests
  - References: Requirement 1, 3, 7, 11
  - [x] 16.1 `main.rs` assembles the full stack (web users + bootstrap, shared checker into auth +
    orchestrator, health source, SSO connectors, expanded metrics); login works with the flag off and
    the console mounts with it on (covered by `login_works_without_console_mounted` + e2e)
  - [x] 16.2 Integration tests: every `/admin/v1` + `/admin/v1/webusers` + `/locks` route rejects
    non-admin (403) and unauthenticated (401); no response leaks a join token, password, or bcrypt
    hash; the bootstrap password is never stored/returned (webuser tests), only logged once in `main`
  - [x] 16.3 Full workspace `cargo test` (389 pass), `cargo clippy --workspace --all-targets` (0
    warnings), and `scripts/check-no-panic.sh` all clean
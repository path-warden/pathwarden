---
type: "Concept"
title: "Admin Web UI — Remaining Work: Task Breakdown"
description: "Tasks to resolve every item in remainingwork.md. Sequenced to unblock the console endtoend first (login), then reconcile the frontend, then close functional holes, then polish. Eac"
resource: "admin-web-ui/remaining-work-tasks.md"
tags:
  - "admin"
  - "web"
  - "remaining"
  - "work"
  - "tasks"
  - "task"
timestamp: "2026-06-30T22:30:32Z"
---
# Admin Web UI — Remaining Work: Task Breakdown

> [!summary]
> per-backend Pathway counts, relay/host churn, provisioning latency histogram); extend MetricsSnapshot and to_prometheus, with tests - [ ] 13.2 Surface the new series in the dashboard

Tasks to resolve every item in `remaining-work.md`. Sequenced to unblock the console end-to-end
first (login), then reconcile the frontend, then close functional holes, then polish. Each task
follows the workspace cadence: failing tests first (RED) → minimal implementation (GREEN) → `cargo
clippy` clean; no `unwrap`/`expect`/`panic` outside tests; `scripts/check-no-panic.sh` stays clean.
All work remains behind `admin_ui_enabled` / `PATHWARD_PROXY_ADMIN_UI_ENABLED`.

Item references point at sections in `remaining-work.md` (e.g. A1) and `requirements.md`.

---

## Phase 1 — Authentication / login wiring (Blocking)

- [ ] 1. Real browser login that mints a console-usable web session
  - Wire the proxy browser-login flow to the auth `SessionManager` so a successful login sets a
    `pathward_session` cookie that `validate()` accepts.
  - References: A1, A2, A4; Requirement 1.2
  - [ ] 1.1 Give `serve_web`/`web::handle` access to a session issuer (thread an
    `Arc<dyn SessionManager>` — or a thin `LoginService` — into `ProxySvc` and the web layer,
    behind the console assembly in `main.rs`)
  - [ ] 1.2 Write failing tests: OIDC callback issues a real session and sets `pathward_session` to a
    token that `SessionManager::validate` accepts; the placeholder `={username}` form is gone
  - [ ] 1.3 Implement OIDC callback → `SessionManager::issue(username, roles, traits, ttl, connector)`
    → `Set-Cookie: pathward_session=<token>; HttpOnly; Secure; SameSite=Lax`; redirect to
    `/web/admin`
  - [ ] 1.4 Write failing tests for `POST /web/login` (form-encoded username/password): valid creds →
    session cookie + redirect; invalid → 401 and the login page with an error
  - [ ] 1.5 Implement `POST /web/login`: parse the form body, verify the credential against the
    configured local-auth/connector path, issue a session on success; reject otherwise

- [ ] 2. Secure the OIDC round-trip (state/nonce)
  - Replace the hardcoded `"state"`/`"nonce"` with generated, stored, single-use values verified on
    callback.
  - References: A3; Requirement 16.3
  - [ ] 2.1 Write failing tests: a callback with an unknown/missing `state` is rejected; a replayed
    `state` is rejected; a matching `state`/`nonce` round-trips
  - [ ] 2.2 Generate random `state`/`nonce` at login, persist them (auth backend, short TTL) keyed to
    the pending login, and verify+consume them on callback (reuse the existing backend store)

- [ ] 3. End-to-end login → console integration test
  - References: A1–A4; Requirement 1.1, 1.2
  - [ ] 3.1 Integration test: drive login → obtain `pathward_session` → call a gated `/admin/v1`
    route and assert `200` (admin) and the session-bound `csrf` cookie is set by `/session`
  - [ ] 3.2 Integration test: an expired/revoked session (logout or lock) → subsequent `/admin/v1`
    request returns `401`

## Phase 2 — Reconcile the frontend source with the embedded bundle (Major)

- [ ] 4. Make the Svelte source the real, building app (or formalize the vanilla bundle)
  - Decide and execute one path so `ui/dist` is reproducible from `ui/src`.
  - References: B1; Requirement 15.3
  - [ ] 4.1 (Path A — recommended) Build out `ui/src` Svelte components for every view
    (dashboard, relays, hosts, pathways, connectors, roles, users, config, audit, locks) plus the
    `api.js` client and session guard, so `npm run build` emits a functional bundle
  - [ ] 4.2 Run `npm ci && npm run build`, commit the generated `ui/dist`, and confirm the embedded
    `Assets` still serve (rust-embed asset tests green)
  - [ ] 4.3 (Path B — alternative) If keeping the hand-written vanilla bundle as canonical, delete the
    stub `ui/src`, update `ui/README.md` to describe the bundle as the source of truth, and remove
    the "CI rebuilds from sources" claim
  - [ ] 4.4 Add a CI check that fails if `ui/dist` is stale relative to its source (build + git-diff),
    matching whatever path 4.1/4.3 chose

- [ ] 5. Frontend tests
  - References: B2; Requirement 14.5
  - [ ] 5.1 Add a test runner (e.g. Vitest) to `ui/package.json` with a `test` script
  - [ ] 5.2 Write API-client tests: CSRF header is sent on mutations, `401`→login redirect, `403`→
    "insufficient privileges" rendering
  - [ ] 5.3 Write view tests: empty states render, the roles editor blocks invalid JSON, the config
    editor only offers runtime-mutable paths

## Phase 3 — Close console feature holes (Major)

- [ ] 6. Surface real service health on the dashboard
  - References: C1; Requirement 2.4
  - [ ] 6.1 Add a health source to `AdminState` (reuse the debug `HealthCheck` aggregate or a small
    `HealthProbe` trait) and write a failing test that a failing check flips `auth_healthy`/
    `proxy_healthy` to `false`
  - [ ] 6.2 Implement `overview` to read live health instead of the hardcoded `true`/`true`; wire the
    source in `main.rs`

- [ ] 7. Populate SSO connectors from cluster config
  - References: C2; Requirement 6.1
  - [ ] 7.1 Write a failing test that `AdminState.connectors` built from a connector config yields the
    expected `ConnectorInfo` list (and never includes `client_secret`)
  - [ ] 7.2 Map the proxy/cluster OIDC connector config into `Vec<ConnectorInfo>` in `main.rs`
    (instead of `Vec::new()`); the proxy `web::handle` and the console share the same connector list

- [ ] 8. Lock listing + locks UI
  - References: C3; Requirement 14.1, 14.2
  - [ ] 8.1 Add `LockStore::list()` (range scan over the lock prefix) returning active locks; write
    failing store tests (create → appears; delete → gone)
  - [ ] 8.2 Add `GET /admin/v1/locks` returning the lock list; write a handler test (admin-gated,
    reflects create/delete)
  - [ ] 8.3 Add a "Locks" view to the SPA (`NAV` entry + list + create/delete form), in whichever
    frontend form Phase 2 settled on

- [ ] 9. Users/groups management from the console
  - References: C4; Requirement 9.2
  - [ ] 9.1 Write failing handler tests: create/delete user, create/delete group, edit a group's role
    binding — each admin-gated, audited, validated (no partial write)
  - [ ] 9.2 Implement `POST/DELETE /admin/v1/users` and `POST/DELETE /admin/v1/groups` (+ binding
    edit) as audited wrappers over the existing SCIM mechanisms
  - [ ] 9.3 Add user/group create/delete + binding edit controls to the SPA users view

## Phase 4 — Cluster-wide dynamic RBAC (Major)

- [ ] 10. Route all RBAC consumers through the shared `DynamicChecker`
  - Make role edits affect Node/App/Kube decisions, not just Pathways.
  - References: D1; Requirement 8.4
  - [ ] 10.1 Inventory every authorization site (auth handlers, proxy/relay verifier, app/kube access)
    and identify which construct or hold a `Checker`/`RoleChecker`
  - [ ] 10.2 Add a shared `Arc<dyn Checker>` (the role store's `DynamicChecker`) to `AuthState` and the
    relevant verifiers; write failing tests that a store role edit changes a non-Pathway decision live
  - [ ] 10.3 Replace the static `RoleChecker` construction at those sites with the shared checker in
    `main.rs`; keep the admin-gate convenience check (`roles.contains("admin")`) as-is

## Phase 5 — Fidelity and observability polish (Minor)

- [ ] 11. Per-field config mutability map
  - References: E1; Design §Data Models
  - [ ] 11.1 Extend the config view DTO to include `mutability: BTreeMap<String, bool>` derived from
    the runtime-mutable allowlist; test that known fields are flagged correctly
  - [ ] 11.2 Update the SPA config view to render the per-field mutability annotation

- [ ] 12. Complete config fidelity for env-only deployments
  - References: E2; Requirement 10.1
  - [ ] 12.1 Capture the remaining env-derived config fields into `env_effective_root` (or load a real
    `Root` from env via the existing override path) so the inspection view is complete; add a test

- [ ] 13. Deeper metrics
  - References: F1; Requirement 12.1
  - [ ] 13.1 Add the gauges/counters the design implied beyond the current three (e.g. per-backend
    Pathway counts, relay/host churn, provisioning latency histogram); extend `MetricsSnapshot` and
    `to_prometheus`, with tests
  - [ ] 13.2 Surface the new series in the dashboard

## Phase 6 — Previously deferred scope (By design — only if reconsidered)

- [ ] 14. Live push updates (optional)
  - References: G1; Requirement 2.2
  - [ ] 14.1 Add `GET /admin/v1/events` (SSE) streaming overview/state deltas; switch the dashboard
    from polling to the stream with a polling fallback

- [ ] 15. Durable audit log (optional)
  - References: G2
  - [ ] 15.1 Back the audit `Log` with a persistent store (or external sink) so events survive
    restart; keep the overflow marker semantics

- [ ] 16. Dedicated CSRF token (optional)
  - References: G3
  - [ ] 16.1 Issue a random per-session CSRF token (stored with the session) instead of reusing the
    session id; update `/session` to emit it and the middleware to compare it
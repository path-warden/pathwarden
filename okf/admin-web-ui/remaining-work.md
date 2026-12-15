---
type: "Concept"
title: "Admin Web UI — Remaining Work"
description: "This document is a centralized, codegrounded audit of everything in the adminwebui feature that is still incomplete: unbuilt phases, stubs, placeholders, hardcoded values, and logi"
resource: "admin-web-ui/remaining-work.md"
tags:
  - "admin"
  - "web"
  - "remaining"
  - "work"
  - "authentication"
  - "login"
timestamp: "2026-06-30T22:30:32Z"
---
# Admin Web UI — Remaining Work

> [!summary]
> This document is a centralized, code-grounded audit of everything in the admin-web-ui feature that is still incomplete: unbuilt phases, stubs, placeholders, hardcoded values, and logic that the...

This document is a centralized, code-grounded audit of everything in the **admin-web-ui** feature
that is still incomplete: unbuilt phases, stubs, placeholders, hardcoded values, and logic that the
design/requirements call for but the implementation does not yet provide. It complements the
completed `tasks.md` (which is fully checked) by recording the gaps discovered during code review.

Status legend: **Blocking** = the feature cannot work in production without it; **Major** = a visible
functional hole behind the `admin_ui_enabled` flag; **Minor** = polish or fidelity gap; **By design**
= deliberately deferred in `design.md` (recorded for completeness, not a defect).

---

## A. Authentication / login wiring — **Blocking**

The console is gated on a `pathward_session` cookie that `pw_websession::SessionManager::validate()`
must verify. Nothing in the browser flow mints such a session today, so the console returns `401`
even after a "successful" login.

- **A1. OIDC callback sets a placeholder cookie, not a real session.**
  `services/proxy/src/web.rs:154` sets `pathward_session={username}` literally. The console
  middleware calls `sessions.validate(token)`, which expects a signed ES256 web-session JWT, so
  validation fails. Real work: on OIDC callback, issue a genuine session via the auth
  `SessionManager` / `/auth/v1/web_sessions` and set that token as the cookie.
  - Requirement 1.2

- **A2. Password login (`POST /web/login`) is unhandled.**
  The login form posts to `/web/login`, but `handle()` (`services/proxy/src/web.rs:167`) only serves
  the static page for that path; a POST falls through to 404. No credential verification, no session
  issuance.
  - Requirement 1.2

- **A3. OIDC `state`/`nonce` are hardcoded placeholders.**
  `web.rs:142` calls `login_redirect("state", "nonce")` and never stores/verifies them, so the SSO
  round-trip has no CSRF protection. Must be generated, persisted, and checked on callback before
  the login path is production-safe.
  - Requirement 16.3 (pre-existing)

- **A4. CSRF cookie issuance presumes a session already exists.**
  The implemented fix sets the `csrf` cookie from `GET /admin/v1/session`, which only works once a
  valid session cookie is present — i.e. it depends on A1/A2 being built.
  - Requirement 16.3

## B. Frontend source vs. embedded artifact are out of sync — **Major**

- **B1. The Svelte source is a skeleton, not the real app.**
  `services/webadmin/ui/src/App.svelte:96` omits per-view rendering and only dumps
  `<pre>{JSON}</pre>`. The functional console is the hand-written `ui/dist/app.js`. Therefore
  `npm run build` would NOT reproduce the committed `dist/` — it would emit the stub. The
  `ui/README.md` claims "CI rebuilds it from these sources and verifies it is in sync," which would
  currently fail. Resolve by either (a) building out real Svelte components so the source compiles to
  an equivalent bundle, or (b) dropping the Svelte pretense and owning the vanilla-JS bundle as the
  source of truth (update README + remove the misleading build claim).
  - Requirement 15.3

- **B2. No frontend tests.**
  `ui/package.json` defines only `dev`/`build`/`preview` — no test runner, no component or
  API-client (CSRF/session/401-403) tests. Task 14.5 was checked but not delivered; only Rust-side
  embed/asset tests exist.
  - Requirement 14 (test coverage)

## C. Console feature gaps — **Major**

- **C1. Dashboard health is hardcoded.**
  `services/webadmin/src/handlers.rs:152-153` always returns `auth_healthy: true,
  proxy_healthy: true`. No health source is wired into `AdminState`, so a degraded service is never
  surfaced.
  - Requirement 2.4

- **C2. SSO connectors are never populated.**
  `bins/pathward-server/src/main.rs:466` wires `connectors: Arc::new(Vec::new())`. The endpoint,
  DTO, and view exist, but the server never loads OIDC connectors from cluster config into
  `AdminState`, so the connectors view is always empty in practice.
  - Requirement 6.1

- **C3. Locks have no UI and no list endpoint.**
  `POST/DELETE /admin/v1/locks` exist and are audited, but (a) the SPA `NAV` (`ui/dist/app.js:288`)
  has no "locks" entry — there is no way to use them from the UI; and (b) `pw_locks::LockStore` has
  no `list()`, so active locks cannot be enumerated. Requirement 14 is backend-only.
  - Requirement 14.1, 14.2

- **C4. Users/groups are read-only.**
  No create/delete/edit-binding from the console; mutations are deferred to the existing `/scim/v2`
  endpoints, but the console UI cannot perform them.
  - Requirement 9.2

## D. Dynamic RBAC scope — **Major**

- **D1. Role edits affect only Pathway authorization.**
  The shared `DynamicChecker` is wired into the orchestrator, so `Pathway` decisions are live.
  Node/App/Kube and other RBAC-gated decisions are not: the auth service holds no `Checker` (admin
  gating is a direct `roles.contains("admin")`), and the app/node access paths were not switched to
  the shared checker. Requirement 8.4 ("subsequent authorization decisions") is satisfied for
  Pathways only, not cluster-wide.
  - Requirement 8.4

## E. Config inspection fidelity — **Minor**

- **E1. Flat `runtime_mutable_paths`, not a per-field `mutability` map.**
  The config view exposes a list of mutable paths rather than the per-field `mutability:
  BTreeMap<String, bool>` the design DTO specified. The UI can edit the mutable subset but does not
  annotate every field's mutability.
  - Design §Data Models (`ConfigView`)

- **E2. Env-only deployments still see a synthesized config.**
  `--config` deployments now use the real parsed `Root` (resolved in review), but env-configured
  clusters still render `env_effective_root`, which only captures the fields `Settings` carries.
  - Requirement 10.1

## F. Observability depth — **Minor**

- **F1. Metrics are minimal.**
  Counters cover only `cert.issued` / `auth.failure` / `pathway.created` (via the `MetricsLog`
  decorator); gauges are derived live. No latency histograms, queue depths, relay/host churn rates,
  or per-backend Pathway breakdowns. The design said "at minimum" these counters/gauges.
  - Requirement 12.1

## G. Deliberately out of scope — **By design** (recorded, not defects)

- **G1. No live push (SSE/WebSocket).** Dashboard polls every 5s; other views fetch on navigation.
  `design.md` explicitly deferred `/admin/v1/events`. Requirement 2.2's "real-time" is poll-based.
- **G2. Audit log is in-memory only.** Overflow is surfaced but not persisted (design non-goal).
- **G3. CSRF token is the session id.** A functional double-submit; a dedicated random per-session
  token would be marginally cleaner.

---

## Suggested resolution order

1. **A** — login → session wiring. Without it the console cannot be used in production.
2. **B** — reconcile Svelte source vs. committed bundle before CI enforces sync.
3. **C1–C3** — health, connector population, locks UI + list endpoint.
4. **D1** — cluster-wide dynamic RBAC, completing the headline "edit permissions" requirement.
5. **C4, E, F** — incremental polish.
6. **G** — only if/when the deferred scope is reconsidered.
---
type: "API Reference"
title: "Requirements Document"
description: "The adminwebui feature delivered the admin console's surface area — a pwwebadmin Axum API, an embedded SPA, dynamic RBAC/role store, runtime config handle, metrics, and the proxy"
resource: "admin-console-completion/requirements.md"
tags:
  - "admin"
  - "console"
  - "completion"
  - "requirements"
  - "document"
  - "introduction"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> The admin-web-ui feature delivered the admin console's surface area — a pw-webadmin Axum API, an embedded SPA, dynamic RBAC/role store, runtime config handle, metrics, and the proxy ingress bridge...

## Introduction

The **admin-web-ui** feature delivered the admin console's surface area — a `pw-webadmin` Axum API,
an embedded SPA, dynamic RBAC/role store, runtime config handle, metrics, and the proxy ingress
bridge — all behind the `admin_ui_enabled` flag. A post-implementation audit
(`specs/admin-web-ui/remaining-work.md`) found several pieces stubbed, hardcoded, or unbuilt, the
most serious being that **no browser login mints a session the console can use** (so the console
returns `401` in production even after a "successful" login).

This feature, **admin-console-completion**, finishes the console to production-ready. The central
decision (made with the product owner) is that pathwarden needs a **self-contained local web-user
login** for the console: a brand-new admin with only a browser must be able to log in without a CLI
certificate or an external identity provider. Local web users (username + hashed password + roles)
are the primary, required login path; OIDC SSO is an optional federation connector; no internal OIDC
server is built.

Scope, in priority order: (1) local web-user login + bootstrap + management, with the browser web
layer unified into a single Axum app; (2) reconciling the frontend so the committed `ui/dist` is
canonical; (3) closing console functional holes — truthful dashboard health, lock listing + UI,
SCIM user/group mutations; (4) a cluster-wide dynamic RBAC checker; (5) optional OIDC SSO,
config-view fidelity, and deeper metrics.

The standing constraints carry over: everything stays behind `admin_ui_enabled` /
`PATHWARD_PROXY_ADMIN_UI_ENABLED`; no secrets in any response; every mutation is admin-gated,
CSRF-protected, and audited; `#![forbid(unsafe_code)]`, no `unwrap`/`expect`/`panic` in non-test
code, and the no-panic gate stays clean. Password hashing reuses the existing `bcrypt` dependency.

### Source of truth

Acceptance criteria trace to the audit items (A1–G3) in `specs/admin-web-ui/remaining-work.md` and
continue the requirement themes from `specs/admin-web-ui/requirements.md`.

---

## Requirements

### Requirement 1 — Local web-user login mints a real session (must-have)

**User Story:** As an administrator with only a browser, I want to log into the console with a local
username and password, so that I can administer the cluster without first obtaining a CLI
certificate or configuring an external IdP.

#### Acceptance Criteria

- WHEN an admin submits the login form (`POST /web/login`) with a username and password that match a
  stored local web user THEN the system SHALL issue a genuine web session via the auth
  `SessionManager` carrying that user's username and roles, and SHALL set `pathward_session` to that
  session token.
- WHEN credentials do not match a stored web user (unknown user or wrong password) THEN the system
  SHALL deny login with HTTP 401, SHALL NOT set a session cookie, and SHALL return the login page in
  an error state.
- Stored web-user passwords SHALL be hashed (bcrypt); the plaintext password SHALL never be stored,
  logged, or returned in any response.
- WHEN a session cookie is set THEN it SHALL be `HttpOnly`, `Secure`, and `SameSite` constrained, and
  validate via `SessionManager::validate`.
- WHEN an authenticated admin loads the console THEN the first `GET /admin/v1/session` SHALL return
  `200` with their identity and SHALL set the `csrf` cookie used for subsequent mutations.
- IF the placeholder login behavior (`pathward_session={username}`) still exists anywhere THEN it
  SHALL be removed.
- References: A1, A2, A4

### Requirement 2 — Bootstrap of the initial admin web user (must-have)

**User Story:** As an operator standing up a new cluster, I want an initial admin web user to exist
on first start, so that I can log into the console before any users have been created.

#### Acceptance Criteria

- WHEN the server starts and `PATHWARD_WEB_ADMIN_USER` and `PATHWARD_WEB_ADMIN_PASSWORD` are set
  THEN the system SHALL ensure a web user with that username, the `admin` role, and the given
  password (hashed) exists.
- IF no web-admin env vars are set AND no web users exist at startup THEN the system SHALL create an
  `admin` web user with a randomly generated password and SHALL log that password exactly once at
  startup (mirroring the existing ephemeral-key / bootstrap-admin-cert warnings), so the operator can
  log in.
- IF web users already exist and no bootstrap env vars are set THEN the system SHALL NOT create or
  modify any web user.
- The bootstrap SHALL NOT overwrite an existing web user's password unless the bootstrap env vars
  explicitly specify that user.
- References: A1, A2

### Requirement 3 — Web-user account management (must-have)

**User Story:** As an administrator, I want to create, list, delete, and set roles/passwords for
local web users from the console, so that I can grant and revoke console access.

#### Acceptance Criteria

- WHEN an admin lists web users THEN the system SHALL return each user's username and roles, and
  SHALL NOT return password hashes or plaintext.
- WHEN an admin creates a web user with a username, roles, and an initial password THEN the system
  SHALL store it with a hashed password and the user SHALL be able to log in.
- WHEN an admin deletes a web user THEN that user SHALL no longer be able to log in, and existing
  sessions for that user SHALL be revocable (via the lock/revoke mechanisms).
- WHEN an admin updates a web user's roles or resets its password THEN the change SHALL apply to
  subsequent logins.
- Each web-user mutation SHALL be admin-gated, CSRF-protected, audited, and validated (reject empty
  username/password, duplicate username on create) with no partial write.
- References: A1, C4

### Requirement 4 — Unified browser web layer (must-have)

**User Story:** As a maintainer, I want one coherent web layer serving login and the console, so that
login works whether or not the admin console is enabled and there is a single code path to reason
about.

#### Acceptance Criteria

- The browser web surface (`/web/login`, `/web/logout`, login POST, the SSO routes, and — when
  enabled — the console assets and `/admin/v1` API) SHALL be served by a single Axum application over
  the proxy TLS ingress; the bespoke hand-rolled HTTP responder SHALL be retired.
- WHEN `admin_ui_enabled` is false THEN browser login SHALL still function and the console
  routes/assets SHALL NOT be mounted.
- WHEN `admin_ui_enabled` is true THEN the console SHALL be merged into the same web app behind the
  admin-session middleware, with the SPA shell public and `/admin/v1` gated.
- The existing login/portal/SSO behaviors SHALL be preserved (their tests migrated to the Axum
  handlers and kept green).
- References: A1, A2, B1

### Requirement 5 — Frontend bundle is canonical and reproducible (must-have)

**User Story:** As a frontend maintainer, I want a single source of truth for the console UI, so that
the shipped console and the maintained source never diverge.

#### Acceptance Criteria

- The hand-written `ui/dist` bundle SHALL be the canonical source of the console UI; the stub
  `ui/src` Svelte skeleton SHALL be removed and `ui/README.md` SHALL be corrected to describe the
  bundle as canonical (no false "rebuilds from Svelte sources" claim).
- WHEN the bundle is embedded THEN the rust-embed asset tests SHALL pass (contains `index.html`, app,
  styles; correct content types; SPA fallback).
- The bundle SHALL render every view (dashboard, relays, host agents, pathways, connectors, roles,
  web users, config, audit, locks) and talk only to `/admin/v1` and the login routes.
- References: B1

### Requirement 6 — Frontend test coverage (should-have)

**User Story:** As a maintainer, I want the console's client behavior covered by tests, so that auth
handling and view logic are verified.

#### Acceptance Criteria

- WHEN frontend tests run THEN they SHALL verify the API client sends the CSRF header on mutations,
  routes `401` to login, and renders `403` as an "insufficient privileges" state.
- WHEN frontend tests run THEN they SHALL verify representative view behavior (empty states, the
  roles editor rejecting invalid JSON, the config editor offering only runtime-mutable paths).
- A `test` script SHALL exist in `ui/package.json` and run these tests.
- References: B2

### Requirement 7 — End-to-end login is verified (must-have)

**User Story:** As a maintainer, I want an automated test proving login through to an authorized
console call, so that the auth wiring cannot silently regress.

#### Acceptance Criteria

- WHEN the local-login flow is driven end-to-end in a test (login with a seeded admin web user) THEN
  obtaining `pathward_session` and calling a gated `/admin/v1` route SHALL return `200`, and the
  `csrf` cookie SHALL be set by `/admin/v1/session`.
- WHEN a session is revoked (logout) or its user is locked/deleted THEN a subsequent `/admin/v1`
  request with that cookie SHALL return `401`.
- References: A1–A4

### Requirement 8 — Dashboard reports real service health (must-have)

**User Story:** As an administrator, I want the dashboard to show actual auth/proxy health, so that a
degraded cluster is visible instead of always-green.

#### Acceptance Criteria

- WHEN the overview is requested THEN the system SHALL report `auth_healthy`/`proxy_healthy` from a
  live health source, not a hardcoded value.
- WHEN a wired health check is failing THEN the corresponding flag SHALL be `false` and the dashboard
  SHALL render a degraded state for that service.
- IF a health source is unavailable THEN the dashboard SHALL show an explicit unknown/error state
  rather than presenting `true` as authoritative.
- References: C1

### Requirement 9 — Lock listing and lock controls in the UI (should-have)

**User Story:** As an administrator, I want to see and manage active locks from the console, so that
revocations are usable, not just API-callable.

#### Acceptance Criteria

- WHEN active locks exist THEN the system SHALL provide an admin endpoint that enumerates them
  (target and metadata).
- WHEN an admin opens the locks view THEN the SPA SHALL list active locks with create and delete
  controls.
- WHEN an admin creates or deletes a lock from the UI THEN the action SHALL be admin-gated,
  CSRF-protected, audited, and reflected within one refresh.
- References: C3

### Requirement 10 — SCIM user/group management from the console (should-have)

**User Story:** As an administrator, I want to manage SCIM users/groups and group role bindings from
the console, so that provisioned-identity membership does not require raw SCIM calls.

#### Acceptance Criteria

- WHEN an admin creates or deletes a SCIM user or group, or edits a group's role binding, through the
  console THEN the system SHALL apply the change via the existing SCIM-backed mechanisms.
- Each such mutation SHALL be admin-gated, CSRF-protected, audited, and validated with no partial
  application on failure.
- WHEN a mutation succeeds THEN the users/groups view SHALL reflect the change.
- This is distinct from local web users (Requirement 3); the console SHALL present them as separate
  concepts.
- References: C4

### Requirement 11 — Cluster-wide dynamic RBAC (must-have)

**User Story:** As an administrator, I want a role edited in the console to affect all authorization
decisions, so that "edit permissions" actually governs access cluster-wide, not just Pathways.

#### Acceptance Criteria

- WHEN a role is created, updated, or deleted through the console THEN the change SHALL take effect
  for subsequent authorization decisions across every RBAC-gated resource (e.g. Node, App, Kube,
  Pathway) without a service restart.
- The cluster SHALL authorize against a single shared checker backed by the role store; no
  RBAC-gated decision SHALL consult a separate, static role catalog the console cannot update.
- The deny-by-default, deny-precedence semantics SHALL be unchanged by this wiring.
- The direct `admin`-role convenience gate MAY remain a simple membership check.
- References: D1

### Requirement 12 — Config view fidelity (should-have)

**User Story:** As an administrator, I want the configuration view to accurately show which fields
are runtime-mutable and to reflect the real effective config, so that I can trust what I'm editing.

#### Acceptance Criteria

- WHEN the config view is requested THEN the system SHALL include a per-field mutability annotation
  (runtime-mutable vs. pending-restart), not only a flat list of mutable paths.
- WHEN the cluster is configured via environment variables (no `--config` file) THEN the effective
  config presented SHALL include the env-derived fields, not a reduced synthetic subset.
- Secret-bearing fields SHALL remain redacted in all cases.
- References: E1, E2

### Requirement 13 — Deeper metrics (should-have)

**User Story:** As an operator, I want richer metrics than three counters, so that the dashboard and
`/metrics` reflect meaningful cluster activity.

#### Acceptance Criteria

- WHEN metrics are produced THEN they SHALL include, beyond the existing counters, at minimum
  per-backend Pathway counts and host/relay utilization trends; additional series MAY be added.
- The new series SHALL appear in both the JSON snapshot and the Prometheus exposition, and SHALL be
  surfaced on the dashboard.
- References: F1

### Requirement 14 — Optional OIDC SSO federation (nice-to-have)

**User Story:** As an administrator at an org with an external IdP, I want optional OIDC SSO login,
so that console users can authenticate through our existing identity provider.

#### Acceptance Criteria

- IF OIDC SSO is implemented THEN the system SHALL add an SSO connector configuration schema and a
  loader that builds connectors from it, feeding both the login flow and the connectors view.
- IF OIDC login is implemented THEN the authorization round-trip SHALL use cryptographically random,
  server-stored, single-use `state`/`nonce` values verified on callback, and a verified login SHALL
  issue a web session from mapped claims.
- WHEN connectors are configured THEN `GET /admin/v1/connectors` SHALL list them without exposing any
  `client_secret`; when none are configured the view SHALL render an explicit empty state.
- OIDC SSO MAY be deferred without blocking the feature; the local web-user path (Requirements 1–3)
  is the required login mechanism.
- References: A3, C2

### Requirement 15 — Other optional enhancements (nice-to-have)

**User Story:** As an operator, I want optional refinements available, so that the console can be
hardened further when warranted.

#### Acceptance Criteria

- IF live push is implemented THEN the system SHALL expose an SSE endpoint streaming overview/state
  deltas and the dashboard SHALL consume it with a polling fallback.
- IF durable audit is implemented THEN audit events SHALL survive a process restart while preserving
  the overflow-marker semantics.
- IF a dedicated CSRF token is implemented THEN the system SHALL issue a random per-session token
  (stored with the session) rather than reusing the session id.
- These items MAY be deferred without blocking the feature.
- References: G1, G2, G3

---

## Out of scope

- Re-implementing admin-web-ui capabilities already delivered and verified, except where an item
  above explicitly extends or corrects them.
- An internal/embedded OIDC *provider* (server). pathwarden's cluster CA + login tokens + local web
  users are the identity sources; OIDC is consumed only as an optional external federation.
- Multi-cluster / federation administration.
- A non-admin end-user portal beyond the existing `/web` app portal.
- Certificate/mTLS-based browser login and the CLI device-flow → web-session bridge (possible future
  conveniences, not required here).
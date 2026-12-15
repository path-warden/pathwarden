---
type: "Concept"
title: "Requirements Document"
description: "Pathwarden currently has no graphical administration surface. Operators interact with the cluster entirely through CLIs (pathward, pathwardctl), raw HTTP endpoints on the auth serv"
resource: "admin-web-ui/requirements.md"
tags:
  - "admin"
  - "web"
  - "requirements"
  - "document"
  - "introduction"
  - "scope"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> It surfaces live cluster state (connected relays, host agents, Pathways VMs, SSO connectors), lets administrators view and manage permissions (roles) and users/groups, exposes the auth/proxy service...

## Introduction

Pathwarden currently has no graphical administration surface. Operators interact
with the cluster entirely through CLIs (`pathward`, `pathwardctl`), raw HTTP
endpoints on the auth service, and static YAML configuration. Observability is
near-zero: the proxy tracks connected relays only as an opaque count, the host
registry cannot be enumerated, and `/metrics` emits a single `pathwarden_up`
gauge.

This feature, **Admin Web UI**, delivers a Teleport-style single-page web
console for administrators, served as embedded static assets from the existing
Rust binary. It surfaces live cluster state (connected relays, host agents,
Pathways VMs, SSO connectors), lets administrators view and manage permissions
(roles) and users/groups, exposes the auth/proxy service configuration for
inspection and the editable subset for modification, and provides access to the
audit log and lock controls.

The stack is fixed by the operator: **Axum** (existing backend framework) for
new HTTP/JSON endpoints, **rust-embed** to bundle the compiled frontend into the
single self-contained binary, and **Svelte** (compiled to vanilla JS) for the
frontend, keeping the embedded payload small.

### Scope-shaping reality (discovered during analysis)

The backend does not yet expose much of what the UI must display or mutate.
These requirements therefore include the **new backend endpoints** needed to
back the UI, not just the frontend itself:

- Connected relays are not enumerable today (`RelayPool` exposes `len()` /
  `contains()` only — `crates/tunnel/src/lib.rs`).
- Connected host agents are not enumerable today (`HostRegistry` has no
  list method — `crates/pathways-remote/src/registry.rs`).
- Roles are static and config-derived with **no persistence or CRUD**
  (`crates/rbac/src/lib.rs`). Editable roles require a new role store.
- Service configuration is **loaded only at startup** and is immutable at
  runtime (`crates/config/src/lib.rs`, `bins/pathward-server/src/main.rs`).
- `/metrics` is effectively empty; there is no counter/gauge instrumentation
  for relays, Pathways, or auth traffic (`services/debug/src/lib.rs`).
- HTTP callers authenticate with a bearer base64-DER **client certificate**;
  there is an existing **web session** mechanism (`/auth/v1/web_sessions`) and
  a browser **login-token device flow** the UI can build on.

Where a capability is technically constrained (notably runtime config
mutation), the requirement states the constraint and the approved fallback
explicitly.

### Terminology

- **Relay** — a reverse SSH tunnel registered by a remote agent in the proxy's
  `RelayPool` (keyed `cluster/node` or `pathway/<id>`).
- **Host agent** — a `pathways-host` process registered in the `HostRegistry`,
  advertising capacity/labels/capabilities to run Pathways.
- **Connector** — an OIDC SSO auth connector (`OidcConnector`) configured for
  browser login.
- **Pathway** — an ephemeral VM tracked in the Pathways store with a
  `ComputeStatus` lifecycle.

---

## Requirements

### Requirement 1 — Administrator authentication and session (must-have)

**User Story:** As a cluster administrator, I want to log into the web console
with my existing pathwarden identity and have my session restricted to admin
privileges, so that only authorized operators can view or change cluster state.

#### Acceptance Criteria

- WHEN an unauthenticated browser requests any console page or admin API route
  THEN the system SHALL redirect to (or return a challenge for) the login flow
  and SHALL NOT render any cluster data.
- WHEN a user completes the login flow (reusing the existing web-session /
  login-token mechanism) THEN the system SHALL establish a browser session bound
  to that user's identity and roles.
- IF the authenticated identity's roles do not include `admin` THEN the system
  SHALL deny access to every admin API route with HTTP 403 and SHALL present an
  "insufficient privileges" state in the UI rather than a blank or broken page.
- WHEN a session's backing credential expires or is revoked (lock created)
  THEN the system SHALL reject subsequent requests with HTTP 401 and the UI
  SHALL return the user to the login flow.
- WHEN an admin explicitly logs out THEN the system SHALL revoke the web session
  server-side such that the session token can no longer be used.
- The console SHALL transmit session credentials only over the existing TLS
  ingress and SHALL protect state-changing requests against CSRF.

### Requirement 2 — Cluster overview dashboard (must-have)

**User Story:** As an administrator, I want a single landing dashboard
summarizing cluster health and live connection counts, so that I can assess
cluster state at a glance.

#### Acceptance Criteria

- WHEN an admin opens the console root THEN the system SHALL display summary
  tiles for: count of connected relays, count of connected host agents, count of
  live Pathways grouped by `ComputeStatus`, and count of configured SSO
  connectors.
- WHEN the underlying counts change THEN the dashboard SHALL reflect the new
  values within a bounded refresh interval (configurable; default ≤ 10s) without
  a full page reload.
- IF a backing data source is unavailable THEN the corresponding tile SHALL show
  an explicit error/unknown state rather than a stale or zero value presented as
  authoritative.
- WHEN the auth or proxy service reports unhealthy via its health check THEN the
  dashboard SHALL surface that degraded status.

### Requirement 3 — Connected relays view (must-have)

**User Story:** As an administrator, I want to see every relay currently
connected to the proxy with its metadata, so that I can verify which nodes and
Pathways have live tunnels.

#### Acceptance Criteria

- The system SHALL provide a new admin API endpoint that enumerates currently
  registered relays, returning for each at minimum: relay id/key, classification
  (cluster node vs. Pathway tunnel), and connection-established time.
- WHEN an admin opens the relays view THEN the system SHALL list all connected
  relays from that endpoint, sortable and filterable by id and classification.
- WHEN a relay disconnects and is removed from the pool THEN it SHALL disappear
  from the list within one refresh interval.
- IF zero relays are connected THEN the view SHALL render an explicit empty
  state.
- The relay enumeration endpoint SHALL require the `admin` role.

### Requirement 4 — Connected host agents view (must-have)

**User Story:** As an administrator, I want to see every Pathways host agent
connected to the cluster with its capacity and labels, so that I can understand
available compute and where Pathways can be scheduled.

#### Acceptance Criteria

- The system SHALL provide a new admin API endpoint that enumerates registered
  host agents, returning for each: host id, advertised capabilities, labels,
  configured capacity, and current in-use slot count.
- WHEN an admin opens the host agents view THEN the system SHALL list all hosts
  with capacity utilization (in-use / capacity, where 0 = unbounded shown
  distinctly).
- WHEN a host agent disconnects THEN it SHALL be removed from the list within one
  refresh interval.
- The host enumeration endpoint SHALL require the `admin` role.

### Requirement 5 — Pathways (connected VMs) view (must-have)

**User Story:** As an administrator, I want to see all Pathways VMs in the
cluster regardless of owner, with their status and placement, so that I can
monitor and manage ephemeral compute.

#### Acceptance Criteria

- WHEN an admin opens the Pathways view THEN the system SHALL list every Pathway
  across all owners with: id, owner, backend, host id (if remote), status,
  labels, created-at, and expires-at.
- The system SHALL provide an admin-scoped listing that is NOT limited to the
  caller's owned Pathways (the existing `/auth/v1/pathways` GET is owner-scoped;
  an admin-scoped listing is required).
- WHEN an admin selects a Pathway THEN the system SHALL display its detail
  including connect info / tunnel key and spec digest.
- WHEN an admin requests termination of a Pathway THEN the system SHALL invoke
  the existing teardown path and the Pathway SHALL transition toward
  `Terminating`/`Terminated`, with the action recorded in the audit log.
- WHEN a Pathway changes status THEN the view SHALL reflect the new status within
  one refresh interval.
- IF an admin lacks the `admin` role THEN the admin-scoped Pathways endpoint
  SHALL return 403.

### Requirement 6 — SSO connectors view (should-have)

**User Story:** As an administrator, I want to see the configured SSO (OIDC)
connectors and their health, so that I can confirm browser login providers are
correctly set up.

#### Acceptance Criteria

- WHEN an admin opens the connectors view THEN the system SHALL list each
  configured OIDC connector with its name, issuer/display metadata, and
  login/callback route paths.
- The system SHALL NOT expose connector client secrets in any API response or in
  the rendered UI.
- IF no connectors are configured THEN the view SHALL render an explicit empty
  state.

### Requirement 7 — Role (permissions) viewing (must-have)

**User Story:** As an administrator, I want to view all roles and the exact
allow/deny rules they contain, so that I can understand the cluster's
authorization model.

#### Acceptance Criteria

- WHEN an admin opens the roles view THEN the system SHALL list all roles known
  to the cluster (built-in and operator-defined), and SHALL visually distinguish
  immutable built-in roles from editable roles.
- WHEN an admin selects a role THEN the system SHALL display its `allow` and
  `deny` rules, each showing resource kinds, actions, and label selectors.
- The role listing endpoint SHALL require the `admin` role.

### Requirement 8 — Role (permissions) creation and editing (must-have)

**User Story:** As an administrator, I want to create new roles and edit existing
custom roles' rules, so that I can manage permissions without editing static
config and restarting.

#### Acceptance Criteria

- The system SHALL provide a **persistent role store** and admin API endpoints to
  create, update, and delete operator-defined roles (the current model is
  static/config-derived with no CRUD).
- WHEN an admin submits a new or edited role THEN the system SHALL validate it
  (well-formed resource kinds, actions, and label selectors; unique name) and
  SHALL reject invalid submissions with a descriptive error and no partial
  write.
- IF an admin attempts to edit or delete a built-in role (`bot`, `app`, `proxy`,
  `node`) or a config-derived role THEN the system SHALL refuse the mutation with
  an explanatory error.
- WHEN a role is created, updated, or deleted THEN the change SHALL take effect
  for subsequent authorization decisions without requiring a service restart, and
  SHALL be recorded in the audit log with the acting admin's identity.
- IF a role deletion would leave a referenced binding dangling THEN the system
  SHALL surface a warning identifying the affected bindings (deletion still
  permitted, but not silently).
- Role mutation endpoints SHALL require the `admin` role.

### Requirement 9 — Users and groups management (should-have)

**User Story:** As an administrator, I want to view users and groups and their
role bindings, so that I can manage who has which permissions.

#### Acceptance Criteria

- WHEN an admin opens the users/groups view THEN the system SHALL list SCIM users
  and groups via the existing `/scim/v2` endpoints, including each group's role
  bindings.
- WHEN an admin creates or deletes a user or group, or edits a group's role
  binding THEN the system SHALL apply the change through the existing SCIM/backend
  mechanisms and reflect it in the list.
- IF a requested user/group mutation fails validation THEN the system SHALL
  surface the error without partial application.
- User/group mutation actions SHALL require the `admin` role and SHALL be audited.

### Requirement 10 — Service configuration inspection (must-have)

**User Story:** As an administrator, I want to view the effective configuration
of the auth and proxy services, so that I can audit how the cluster is currently
configured.

#### Acceptance Criteria

- WHEN an admin opens the configuration view THEN the system SHALL display the
  effective, fully-resolved config for the auth and proxy services (including the
  Pathways config), with secret-bearing fields redacted.
- The system SHALL clearly indicate, per field, whether it is editable at runtime
  or requires a restart to change (see Requirement 11).
- The configuration inspection endpoint SHALL require the `admin` role.

### Requirement 11 — Service configuration modification (must-have, constrained)

**User Story:** As an administrator, I want to change as much of the auth and
proxy configuration as safely possible from the console, so that I can tune the
cluster without hand-editing YAML and restarting.

#### Acceptance Criteria

- WHEN an admin submits a configuration change THEN the system SHALL validate it
  against the same schema/constraints used at load time (`deny_unknown_fields`,
  type checks) and SHALL reject invalid input with a field-level error and no
  partial application.
- The system SHALL define an explicit **runtime-mutable subset** of configuration
  (e.g. rate limits, TTL caps, Pathways limits/labels, log level) and SHALL apply
  changes in that subset live, without a restart.
- IF an admin edits a field outside the runtime-mutable subset THEN the system
  SHALL persist the desired change and clearly mark it as **pending restart**,
  rather than silently ignoring it or implying it took effect immediately.
- WHEN any configuration change is applied or staged THEN the system SHALL record
  it in the audit log with the acting admin's identity and the before/after
  values (secrets redacted).
- Configuration mutation endpoints SHALL require the `admin` role.
- **Risk:** runtime config mutation is not currently supported anywhere in the
  codebase; the design must justify the mutation/persistence mechanism and the
  boundary of the runtime-mutable subset. This is the highest-risk requirement.

### Requirement 12 — Metrics instrumentation and surfacing (must-have)

**User Story:** As an administrator, I want meaningful live metrics about relays,
host agents, Pathways, and auth traffic, so that the dashboard and views reflect
real cluster activity.

#### Acceptance Criteria

- The system SHALL add instrumentation that at minimum exposes: connected relay
  count, connected host-agent count and aggregate capacity utilization, live
  Pathway counts by status, and auth request/issuance counts.
- WHEN the console requests metrics THEN the system SHALL return current values
  through an admin API suitable for the UI (JSON), in addition to (not replacing)
  the existing Prometheus `/metrics` surface.
- The metrics values surfaced to the UI SHALL be consistent with the
  enumeration endpoints (Requirements 3–5) within one refresh interval.

### Requirement 13 — Audit log view (should-have)

**User Story:** As an administrator, I want to browse and filter the audit log
from the console, so that I can review security-relevant events including actions
taken through this UI.

#### Acceptance Criteria

- WHEN an admin opens the audit view THEN the system SHALL list audit events via
  the existing admin-only `/auth/v1/audit` endpoint, filterable by event kind and
  bounded by a result limit.
- WHEN an admin performs a mutating action in the console (role change, config
  change, Pathway termination, lock) THEN a corresponding audit event SHALL be
  present in the audit view.
- IF the audit buffer has overflowed THEN the view SHALL surface the
  `audit.buffer_overflow` marker so the admin knows events were dropped.

### Requirement 14 — Lock (revocation) controls (should-have)

**User Story:** As an administrator, I want to lock and unlock users or bots from
the console, so that I can revoke access quickly during an incident.

#### Acceptance Criteria

- WHEN an admin creates a lock for a target identity THEN the system SHALL call
  the existing admin lock endpoint and the target SHALL be denied subsequent
  access.
- WHEN an admin deletes a lock THEN the system SHALL remove it via the existing
  endpoint.
- Lock create/delete actions SHALL require the `admin` role and SHALL be audited.

### Requirement 15 — Single-binary embedded delivery (must-have)

**User Story:** As an operator, I want the entire console shipped inside the
existing pathwarden binary, so that deployment remains a single self-contained
executable with no separate web server.

#### Acceptance Criteria

- The system SHALL embed the compiled Svelte frontend into the Rust binary at
  compile time via rust-embed, serving all assets from the existing Axum/HTTP
  surface.
- WHEN the binary is built THEN no external web server, runtime Node process, or
  separate static-asset hosting SHALL be required to serve the console.
- The build SHALL compile the Svelte app to static assets as part of producing
  the binary, and the embedded asset payload SHALL be kept small (compiled
  vanilla JS, compressed assets).
- WHEN an asset is requested THEN the system SHALL serve it with correct content
  types and SHALL fall back to the SPA entry point for client-side routes.

### Requirement 16 — Security and least privilege (must-have)

**User Story:** As a security-conscious operator, I want the console to enforce
least privilege and safe handling of secrets, so that adding a UI does not widen
the cluster's attack surface.

#### Acceptance Criteria

- Every admin API route added by this feature SHALL enforce the `admin` role
  server-side; the frontend SHALL NOT be the sole gate.
- The system SHALL NOT return secrets (CA private keys, connector client secrets,
  join tokens, session signing material) in any console API response.
- All state-changing endpoints SHALL validate and sanitize input at the
  boundary and SHALL be protected against CSRF.
- WHEN an admin action mutates cluster state THEN the action SHALL be auditable
  with the acting identity.
- The console SHALL apply standard browser hardening headers (e.g.
  Content-Security-Policy, X-Content-Type-Options, frame ancestors restriction)
  appropriate to a self-hosted single-origin SPA.

---

## Out of scope (this iteration)

- Non-admin / end-user self-service portal (the existing `/web` login + app
  portal remains as-is).
- Editing built-in or config-file-derived roles (only new operator roles in the
  role store are editable).
- Persisting the audit log to durable storage (remains the in-memory ring
  buffer; only surfaced read-only).
- Mutating configuration fields outside the defined runtime-mutable subset
  beyond staging them as pending-restart.
- Multi-cluster / federation administration.
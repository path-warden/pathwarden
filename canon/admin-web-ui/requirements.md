---
schema_version: 1
id: OKF-YGAT459AEWJ1
type: requirement
---

# Requirements Document

## Problem

Pathwarden currently has no graphical administration surface. Operators
interact with the cluster entirely through CLIs (`pathward`, `pathwardctl`),
raw HTTP endpoints on the auth service, and static YAML configuration.
Observability is near-zero: the proxy tracks connected relays only as an
opaque count, the host registry cannot be enumerated, and `/metrics` emits a
single `pathwarden_up` gauge.

Administrators need a Teleport-style single-page web console, served as
embedded static assets from the existing Rust binary, that surfaces live
cluster state (connected relays, host agents, Pathways VMs, SSO connectors),
lets them view and manage permissions (roles) and users/groups, exposes the
auth/proxy service configuration for inspection and the editable subset for
modification, and provides access to the audit log and lock controls.
Because much of this backend surface does not exist yet (relay/host
enumeration, a persistent/editable role store, runtime config mutation,
meaningful metrics), this also requires new backend endpoints, not just a
frontend.

## Requirements

### Requirement 1 — Administrator authentication and session (must-have)

#### User Story: As a cluster administrator, I want to log into the web console with my existing pathwarden identity and have my session restricted to admin privileges, so that only authorized operators can view or change cluster state.

#### Acceptance Criteria

[REQ-001] WHEN an unauthenticated browser requests any console page or admin API route THEN the system SHALL redirect to (or return a challenge for) the login flow and SHALL NOT render any cluster data.
[REQ-002] WHEN a user completes the login flow (reusing the existing web-session / login-token mechanism) THEN the system SHALL establish a browser session bound to that user's identity and roles.
[REQ-003] IF the authenticated identity's roles do not include `admin` THEN the system SHALL deny access to every admin API route with HTTP 403 and SHALL present an "insufficient privileges" state in the UI rather than a blank or broken page.
[REQ-004] WHEN a session's backing credential expires or is revoked (lock created) THEN the system SHALL reject subsequent requests with HTTP 401 and the UI SHALL return the user to the login flow.
[REQ-005] WHEN an admin explicitly logs out THEN the system SHALL revoke the web session server-side such that the session token can no longer be used.
[REQ-006] The console SHALL transmit session credentials only over the existing TLS ingress and SHALL protect state-changing requests against CSRF.

### Requirement 2 — Cluster overview dashboard (must-have)

#### User Story: As an administrator, I want a single landing dashboard summarizing cluster health and live connection counts, so that I can assess cluster state at a glance.

#### Acceptance Criteria

[REQ-007] WHEN an admin opens the console root THEN the system SHALL display summary tiles for: count of connected relays, count of connected host agents, count of live Pathways grouped by `ComputeStatus`, and count of configured SSO connectors.
[REQ-008] WHEN the underlying counts change THEN the dashboard SHALL reflect the new values within a bounded refresh interval (configurable; default ≤ 10s) without a full page reload.
[REQ-009] IF a backing data source is unavailable THEN the corresponding tile SHALL show an explicit error/unknown state rather than a stale or zero value presented as authoritative.
[REQ-010] WHEN the auth or proxy service reports unhealthy via its health check THEN the dashboard SHALL surface that degraded status.

### Requirement 3 — Connected relays view (must-have)

#### User Story: As an administrator, I want to see every relay currently connected to the proxy with its metadata, so that I can verify which nodes and Pathways have live tunnels.

#### Acceptance Criteria

[REQ-011] The system SHALL provide a new admin API endpoint that enumerates currently registered relays, returning for each at minimum: relay id/key, classification (cluster node vs. Pathway tunnel), and connection-established time.
[REQ-012] WHEN an admin opens the relays view THEN the system SHALL list all connected relays from that endpoint, sortable and filterable by id and classification.
[REQ-013] WHEN a relay disconnects and is removed from the pool THEN it SHALL disappear from the list within one refresh interval.
[REQ-014] IF zero relays are connected THEN the view SHALL render an explicit empty state.
[REQ-015] The relay enumeration endpoint SHALL require the `admin` role.

### Requirement 4 — Connected host agents view (must-have)

#### User Story: As an administrator, I want to see every Pathways host agent connected to the cluster with its capacity and labels, so that I can understand available compute and where Pathways can be scheduled.

#### Acceptance Criteria

[REQ-016] The system SHALL provide a new admin API endpoint that enumerates registered host agents, returning for each: host id, advertised capabilities, labels, configured capacity, and current in-use slot count.
[REQ-017] WHEN an admin opens the host agents view THEN the system SHALL list all hosts with capacity utilization (in-use / capacity, where 0 = unbounded shown distinctly).
[REQ-018] WHEN a host agent disconnects THEN it SHALL be removed from the list within one refresh interval.
[REQ-019] The host enumeration endpoint SHALL require the `admin` role.

### Requirement 5 — Pathways (connected VMs) view (must-have)

#### User Story: As an administrator, I want to see all Pathways VMs in the cluster regardless of owner, with their status and placement, so that I can monitor and manage ephemeral compute.

#### Acceptance Criteria

[REQ-020] WHEN an admin opens the Pathways view THEN the system SHALL list every Pathway across all owners with: id, owner, backend, host id (if remote), status, labels, created-at, and expires-at.
[REQ-021] The system SHALL provide an admin-scoped listing that is NOT limited to the caller's owned Pathways (the existing `/auth/v1/pathways` GET is owner-scoped; an admin-scoped listing is required).
[REQ-022] WHEN an admin selects a Pathway THEN the system SHALL display its detail including connect info / tunnel key and spec digest.
[REQ-023] WHEN an admin requests termination of a Pathway THEN the system SHALL invoke the existing teardown path and the Pathway SHALL transition toward `Terminating`/`Terminated`, with the action recorded in the audit log.
[REQ-024] WHEN a Pathway changes status THEN the view SHALL reflect the new status within one refresh interval.
[REQ-025] IF an admin lacks the `admin` role THEN the admin-scoped Pathways endpoint SHALL return 403.

### Requirement 6 — SSO connectors view (should-have)

#### User Story: As an administrator, I want to see the configured SSO (OIDC) connectors and their health, so that I can confirm browser login providers are correctly set up.

#### Acceptance Criteria

[REQ-026] WHEN an admin opens the connectors view THEN the system SHALL list each configured OIDC connector with its name, issuer/display metadata, and login/callback route paths.
[REQ-027] The system SHALL NOT expose connector client secrets in any API response or in the rendered UI.
[REQ-028] IF no connectors are configured THEN the view SHALL render an explicit empty state.

### Requirement 7 — Role (permissions) viewing (must-have)

#### User Story: As an administrator, I want to view all roles and the exact allow/deny rules they contain, so that I can understand the cluster's authorization model.

#### Acceptance Criteria

[REQ-029] WHEN an admin opens the roles view THEN the system SHALL list all roles known to the cluster (built-in and operator-defined), and SHALL visually distinguish immutable built-in roles from editable roles.
[REQ-030] WHEN an admin selects a role THEN the system SHALL display its `allow` and `deny` rules, each showing resource kinds, actions, and label selectors.
[REQ-031] The role listing endpoint SHALL require the `admin` role.

### Requirement 8 — Role (permissions) creation and editing (must-have)

#### User Story: As an administrator, I want to create new roles and edit existing custom roles' rules, so that I can manage permissions without editing static config and restarting.

#### Acceptance Criteria

[REQ-032] The system SHALL provide a **persistent role store** and admin API endpoints to create, update, and delete operator-defined roles (the current model is static/config-derived with no CRUD).
[REQ-033] WHEN an admin submits a new or edited role THEN the system SHALL validate it (well-formed resource kinds, actions, and label selectors; unique name) and SHALL reject invalid submissions with a descriptive error and no partial write.
[REQ-034] IF an admin attempts to edit or delete a built-in role (`bot`, `app`, `proxy`, `node`) or a config-derived role THEN the system SHALL refuse the mutation with an explanatory error.
[REQ-035] WHEN a role is created, updated, or deleted THEN the change SHALL take effect for subsequent authorization decisions without requiring a service restart, and SHALL be recorded in the audit log with the acting admin's identity.
[REQ-036] IF a role deletion would leave a referenced binding dangling THEN the system SHALL surface a warning identifying the affected bindings (deletion still permitted, but not silently).
[REQ-037] Role mutation endpoints SHALL require the `admin` role.

### Requirement 9 — Users and groups management (should-have)

#### User Story: As an administrator, I want to view users and groups and their role bindings, so that I can manage who has which permissions.

#### Acceptance Criteria

[REQ-038] WHEN an admin opens the users/groups view THEN the system SHALL list SCIM users and groups via the existing `/scim/v2` endpoints, including each group's role bindings.
[REQ-039] WHEN an admin creates or deletes a user or group, or edits a group's role binding THEN the system SHALL apply the change through the existing SCIM/backend mechanisms and reflect it in the list.
[REQ-040] IF a requested user/group mutation fails validation THEN the system SHALL surface the error without partial application.
[REQ-041] User/group mutation actions SHALL require the `admin` role and SHALL be audited.

### Requirement 10 — Service configuration inspection (must-have)

#### User Story: As an administrator, I want to view the effective configuration of the auth and proxy services, so that I can audit how the cluster is currently configured.

#### Acceptance Criteria

[REQ-042] WHEN an admin opens the configuration view THEN the system SHALL display the effective, fully-resolved config for the auth and proxy services (including the Pathways config), with secret-bearing fields redacted.
[REQ-043] The system SHALL clearly indicate, per field, whether it is editable at runtime or requires a restart to change (see Requirement 11).
[REQ-044] The configuration inspection endpoint SHALL require the `admin` role.

### Requirement 11 — Service configuration modification (must-have, constrained)

#### User Story: As an administrator, I want to change as much of the auth and proxy configuration as safely possible from the console, so that I can tune the cluster without hand-editing YAML and restarting.

#### Acceptance Criteria

[REQ-045] WHEN an admin submits a configuration change THEN the system SHALL validate it against the same schema/constraints used at load time (`deny_unknown_fields`, type checks) and SHALL reject invalid input with a field-level error and no partial application.
[REQ-046] The system SHALL define an explicit **runtime-mutable subset** of configuration (e.g. rate limits, TTL caps, Pathways limits/labels, log level) and SHALL apply changes in that subset live, without a restart.
[REQ-047] IF an admin edits a field outside the runtime-mutable subset THEN the system SHALL persist the desired change and clearly mark it as **pending restart**, rather than silently ignoring it or implying it took effect immediately.
[REQ-048] WHEN any configuration change is applied or staged THEN the system SHALL record it in the audit log with the acting admin's identity and the before/after values (secrets redacted).
[REQ-049] Configuration mutation endpoints SHALL require the `admin` role.
[REQ-050] **Risk:** runtime config mutation is not currently supported anywhere in the codebase; the design SHALL justify the mutation/persistence mechanism and the boundary of the runtime-mutable subset. This is the highest-risk requirement.

### Requirement 12 — Metrics instrumentation and surfacing (must-have)

#### User Story: As an administrator, I want meaningful live metrics about relays, host agents, Pathways, and auth traffic, so that the dashboard and views reflect real cluster activity.

#### Acceptance Criteria

[REQ-051] The system SHALL add instrumentation that at minimum exposes: connected relay count, connected host-agent count and aggregate capacity utilization, live Pathway counts by status, and auth request/issuance counts.
[REQ-052] WHEN the console requests metrics THEN the system SHALL return current values through an admin API suitable for the UI (JSON), in addition to (not replacing) the existing Prometheus `/metrics` surface.
[REQ-053] The metrics values surfaced to the UI SHALL be consistent with the enumeration endpoints (Requirements 3–5) within one refresh interval.

### Requirement 13 — Audit log view (should-have)

#### User Story: As an administrator, I want to browse and filter the audit log from the console, so that I can review security-relevant events including actions taken through this UI.

#### Acceptance Criteria

[REQ-054] WHEN an admin opens the audit view THEN the system SHALL list audit events via the existing admin-only `/auth/v1/audit` endpoint, filterable by event kind and bounded by a result limit.
[REQ-055] WHEN an admin performs a mutating action in the console (role change, config change, Pathway termination, lock) THEN a corresponding audit event SHALL be present in the audit view.
[REQ-056] IF the audit buffer has overflowed THEN the view SHALL surface the `audit.buffer_overflow` marker so the admin knows events were dropped.

### Requirement 14 — Lock (revocation) controls (should-have)

#### User Story: As an administrator, I want to lock and unlock users or bots from the console, so that I can revoke access quickly during an incident.

#### Acceptance Criteria

[REQ-057] WHEN an admin creates a lock for a target identity THEN the system SHALL call the existing admin lock endpoint and the target SHALL be denied subsequent access.
[REQ-058] WHEN an admin deletes a lock THEN the system SHALL remove it via the existing endpoint.
[REQ-059] Lock create/delete actions SHALL require the `admin` role and SHALL be audited.

### Requirement 15 — Single-binary embedded delivery (must-have)

#### User Story: As an operator, I want the entire console shipped inside the existing pathwarden binary, so that deployment remains a single self-contained executable with no separate web server.

#### Acceptance Criteria

[REQ-060] The system SHALL embed the compiled Svelte frontend into the Rust binary at compile time via rust-embed, serving all assets from the existing Axum/HTTP surface.
[REQ-061] WHEN the binary is built THEN no external web server, runtime Node process, or separate static-asset hosting SHALL be required to serve the console.
[REQ-062] The build SHALL compile the Svelte app to static assets as part of producing the binary, and the embedded asset payload SHALL be kept small (compiled vanilla JS, compressed assets).
[REQ-063] WHEN an asset is requested THEN the system SHALL serve it with correct content types and SHALL fall back to the SPA entry point for client-side routes.

### Requirement 16 — Security and least privilege (must-have)

#### User Story: As a security-conscious operator, I want the console to enforce least privilege and safe handling of secrets, so that adding a UI does not widen the cluster's attack surface.

#### Acceptance Criteria

[REQ-064] Every admin API route added by this feature SHALL enforce the `admin` role server-side; the frontend SHALL NOT be the sole gate.
[REQ-065] The system SHALL NOT return secrets (CA private keys, connector client secrets, join tokens, session signing material) in any console API response.
[REQ-066] All state-changing endpoints SHALL validate and sanitize input at the boundary and SHALL be protected against CSRF.
[REQ-067] WHEN an admin action mutates cluster state THEN the action SHALL be auditable with the acting identity.
[REQ-068] The console SHALL apply standard browser hardening headers (e.g. Content-Security-Policy, X-Content-Type-Options, frame ancestors restriction) appropriate to a self-hosted single-origin SPA.

[REQ-069] ---

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Designs

- OKF-Q74G7WX5JC7E

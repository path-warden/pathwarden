---
schema_version: 1
id: OKF-AN1FZXARVXEV
type: requirement
---

# Requirements Document

## Problem

A full-workspace review of pathwarden against Teleport surfaced a set of defects that fall into three
buckets: **exploitable security holes**, **architectural guarantees the documentation makes but the
code does not keep**, and **duplicated code that has already drifted into latent bugs**. This spec
scopes the remediation of those three buckets. It deliberately excludes the large Teleport *feature
parity* gaps (Kubernetes per-request RBAC, tunneled node SSH, session recording, per-session MFA,
access requests, SAML/GitHub SSO, HSM/KMS CA keys, phased CA rotation, bot generation counters) —
those are a separate roadmap and are listed in "Out of Scope" so the boundary is explicit.

The unifying theme of the highest-severity findings is not missing code but **security-critical code
that is written and unit-tested yet never wired onto the request path** (live-session lock
enforcement, connection limits, the app-JWT injector). Accordingly this spec treats "enforced on the
real data path" — not "implemented in a crate" — as the definition of done, and adds a standing
guardrail so enforcement cannot silently regress.

### Priority tiers

- **Must-have (P0):** the exploitable authentication/authorization defects and the enforcement gaps.
  Nothing else ships until these are closed.
- **Should-have (P1):** resolving the single-instance-vs-documentation contradiction and the routing
  correctness bug, plus the consolidations that fix confirmed drift bugs (CA-pinning, TLS config).
- **Nice-to-have (P2):** the remaining hygiene consolidations (framing, reconnect loops, backend SQL).

### Key scoping decision (flagged for confirmation)

Requirement 7 mandates building the **cross-instance coordination tier** so pathwarden can run as
multiple instances behind a load balancer with the revocation, routing, and consistency guarantees
the documentation already implies. Concretely this means: a Postgres `LISTEN` consumer that fans
backend change events to every instance's watchers, backend-native globally-unique compare-and-swap
revisions, single-writer coordination for the TTL sweeper, and a relay-reachability model in which a
user connection landing on any instance can still reach a relay whose tunnel terminated on another
instance. Backends that structurally cannot provide these guarantees (in-memory, single-process
SQLite) SHALL remain single-node and fail fast if configured for scale; a multi-instance backend
(Postgres) SHALL provide them.

## Requirements

### Requirement 1 — Auth API identity must be cryptographically verified (P0)

#### User Story: As a cluster operator, I want the auth API to trust only certificates the cluster CA actually signed and that the caller actually holds, so that no one can self-assert an admin identity by presenting a forged certificate.

#### Acceptance Criteria

[REQ-001] WHEN a request reaches any authenticated auth-service endpoint THEN the system SHALL derive the caller's identity only from a certificate whose signature has been verified against a currently active cluster CA certificate.
[REQ-002] WHEN a caller presents a certificate that is not chained to an active cluster CA THEN the system SHALL reject the request as unauthenticated and SHALL NOT read any identity, role, or trait field from that certificate.
[REQ-003] WHEN the caller's identity is established THEN the system SHALL bind that identity to a cryptographic proof of private-key possession (either the verified TLS client certificate of the connection, or an equivalent proof), so that a copied certificate blob alone is insufficient.
[REQ-004] IF the auth path is fronted by the proxy THEN the proxy SHALL be the only party permitted to assert caller identity to the auth service, and the auth service SHALL ignore any client-supplied identity header that the proxy did not set.
[REQ-005] WHEN an admin-gated endpoint is invoked THEN the system SHALL grant access only if the verified certificate's authoritative roles include the required role, where "authoritative roles" come from the CA-signed role extension and never from an unverified request field.
[REQ-006] WHEN CA rotation has produced multiple active CA certificates THEN identity verification SHALL accept a caller certificate signed by any currently active CA (honoring the rotation grace period).

### Requirement 2 — Trusted source-IP handling (P0)

#### User Story: As a security engineer, I want the client source IP used for rate limiting, IP pinning, and audit to be established by the proxy, so that a client cannot spoof it.

#### Acceptance Criteria

[REQ-007] WHEN the proxy forwards a connection to the auth service THEN the proxy SHALL set the trusted client-IP header from the real peer address of the inbound connection.
[REQ-008] WHEN the auth service reads the client IP THEN it SHALL use only the proxy-set trusted header and SHALL ignore any client-supplied copy of that header.
[REQ-009] WHEN certificate IP pinning is enforced THEN the pinned-IP comparison SHALL use the proxy-established source IP from Acceptance Criterion 1.
[REQ-010] IF the trusted client-IP header is absent on a path that requires it THEN the system SHALL fail closed for IP-pinned operations rather than treating the source as unrestricted.

### Requirement 3 — SCIM and WebAuthn endpoints must be authorized (P0)

#### User Story: As a cluster operator, I want provisioning and credential endpoints to require authorization, so that reaching the auth port does not let an attacker escalate roles or enumerate second factors.

#### Acceptance Criteria

[REQ-011] WHEN any SCIM `/scim/v2/*` endpoint is invoked THEN the system SHALL require a valid provisioning credential and SHALL reject unauthenticated requests.
[REQ-012] WHEN a SCIM create or update would establish a group-to-role binding THEN the system SHALL apply it only for an authorized provisioning caller.
[REQ-013] WHEN a WebAuthn credential-storage endpoint is invoked THEN the system SHALL require an authorized caller.
[REQ-014] WHEN a WebAuthn credential-enumeration endpoint (e.g. "does user X have credentials", "list credential IDs for user X") is invoked THEN the system SHALL require authorization and SHALL NOT act as an unauthenticated oracle for whether a given user has a registered second factor.
[REQ-015] WHEN an unauthorized caller invokes any endpoint covered by this requirement THEN the system SHALL return an authorization error and SHALL emit an audit event for the denied attempt.

### Requirement 4 — Live-session lock enforcement on the data path (P0)

#### User Story: As a security operator, I want locking a user to tear down that user's already-open sessions, so that revocation is immediate and not deferred until certificate expiry.

#### Acceptance Criteria

[REQ-016] WHEN a proxied app, SSH, or Kube session is being established THEN the system SHALL check for an active lock on the session's identity before bridging traffic, and SHALL refuse the session if a lock is present (fail closed on backend error).
[REQ-017] WHILE a proxied session is live THEN the system SHALL watch for a lock targeting that session's identity and SHALL terminate the session promptly when such a lock appears.
[REQ-018] WHEN a lock is created for a user THEN any of that user's live sessions on the same instance SHALL be terminated without waiting for certificate expiry.
[REQ-019] WHEN the connection-limit control is configured THEN the system SHALL enforce it on the real session-establishment path (not only in unit tests).
[REQ-020] WHEN a session is established or terminated THEN the system SHALL emit a corresponding audit event from the enforcing component.

### Requirement 5 — App-JWT correctness and reserved-header hygiene (P0)

#### User Story: As an application owner behind pathwarden, I want the injected identity JWT to be real, correctly named, and un-spoofable, so that my upstream can trust it.

#### Acceptance Criteria

[REQ-021] WHEN the app relay proxies an HTTP request THEN the system SHALL inject a valid, non-empty, cluster-signed app JWT for the session identity.
[REQ-022] WHEN the app relay injects identity headers THEN the header name SHALL be a pathwarden-branded name and SHALL NOT be the literal `Teleport-Jwt-Assertion`.
[REQ-023] WHEN an inbound request carries any reserved header the relay is responsible for (the app-JWT header and any `X-Forwarded-*` headers the relay sets) THEN the system SHALL strip the inbound value before injecting its own, so a client cannot spoof it.
[REQ-024] WHEN the relay sets forwarding headers THEN the values SHALL reflect the real request (e.g. the original host and the real client address), not a placeholder such as the app name.
[REQ-025] WHERE no branded product name has been chosen THEN the design SHALL define the header name once, in a single shared constant, so it cannot drift across components.

### Requirement 6 — Durable, append-only audit log (P0)

#### User Story: As a compliance auditor, I want audit history to survive restarts and load, so that I can answer "who accessed what, when" after the fact.

#### Acceptance Criteria

[REQ-026] WHEN an audit event is emitted THEN the system SHALL persist it to durable storage such that it survives a process restart.
[REQ-027] WHEN audit events are persisted THEN the store SHALL be append-only from the caller's perspective (no in-place overwrite of prior events).
[REQ-028] WHEN audit volume exceeds any in-memory buffer THEN the system SHALL NOT silently drop persisted history; any bounded in-memory buffer SHALL act only as a cache in front of the durable store.
[REQ-029] WHEN an operator searches the audit log THEN the system SHALL support retrieval by time range with pagination, in addition to filtering by event kind.
[REQ-030] WHEN an audit event is persisted THEN it SHALL carry at minimum a unique identifier, a timestamp, the actor, and the event kind.

### Requirement 7 — Cross-instance coordination (multi-instance correctness) (P1)

#### User Story: As an operator, I want to run pathwarden as multiple instances behind a load balancer, so that the control and data planes scale and stay highly available while revocation, routing, and consistency guarantees still hold across every instance.

#### Acceptance Criteria

[REQ-031] WHEN a state change (put/delete) is committed on one instance THEN watchers on every other instance sharing the backend SHALL observe the corresponding change event, so that locks, role edits, SCIM bindings, config changes, and session revocation propagate cluster-wide.
[REQ-032] WHEN the cross-instance change-propagation channel drops and reconnects THEN each affected watcher SHALL resynchronize its watched state so that no change is permanently missed.
[REQ-033] WHEN two instances perform concurrent compare-and-swap against the same key THEN the revision scheme SHALL be backend-native and globally unique such that at most one succeeds, so single-use join tokens and other optimistic updates cannot suffer lost updates.
[REQ-034] WHEN multiple instances share a backend with TTL entries THEN expired-entry sweeping SHALL be coordinated so that a delete is performed and its event emitted by a single writer, not duplicated per instance.
[REQ-035] WHEN a relay's reverse tunnel terminates on one instance and a user connection arrives on another instance THEN the system SHALL still route the user to that relay's target.
[REQ-036] WHEN the server is configured with a multi-instance-capable backend (Postgres) THEN it SHALL start with the cross-instance guarantees in Acceptance Criteria 1–5 active, and SHALL fail fast at startup if any required coordination component cannot be initialized.
[REQ-037] WHEN the server is configured with a backend that cannot provide these guarantees (in-memory or single-process SQLite) THEN it SHALL run in single-node mode and SHALL refuse to start if the configuration also requests horizontal scale, with a clear error.
[REQ-038] WHEN the architecture and design documents describe cross-instance behavior THEN those documents SHALL be corrected to match what the code guarantees for each backend.

### Requirement 8 — Target-aware relay routing (P1)

#### User Story: As a user, I want my connection routed to a relay that actually serves my target resource, so that access is deterministic when more than one relay is connected.

#### Acceptance Criteria

[REQ-039] WHEN the proxy bridges a user connection to a relay THEN it SHALL select a relay that advertises the certificate's routed target (app/resource), rather than an arbitrary relay from the pool.
[REQ-040] WHEN no connected relay advertises the routed target THEN the system SHALL fail with a clear "no relay for target" error rather than bridging to a relay that will drop the channel.
[REQ-041] WHEN multiple relays advertise the same target THEN the system SHALL select among only the healthy ones.
[REQ-042] WHEN a relay's tunnel has terminated THEN the system SHALL NOT select it for routing (stale/zombie pool entries SHALL be excluded).
[REQ-043] WHEN federation bridges a cross-cluster channel THEN it SHALL apply the same target-aware selection as the local path.
[REQ-044] WHEN multiple instances of the same cluster share a backend THEN target selection SHALL consider relays reachable across those instances (including a relay whose tunnel terminated on another instance of the same cluster, per Requirement 7.5), not only relays in the local process pool.
[REQ-045] WHEN a routed target belongs to a relay in a different cluster THEN the proxy SHALL NOT select that relay directly; cross-cluster access SHALL occur only via the federation path (Requirement 12), which performs target-aware selection among the destination cluster's own relays.

### Requirement 9 — Enforcement guardrail tests (P0, cross-cutting)

#### User Story: As a maintainer, I want an automated test per security control that proves the control is on the real request path, so that "implemented" cannot drift away from "enforced."

#### Acceptance Criteria

[REQ-046] WHEN the test suite runs THEN it SHALL include, for each control in Requirements 1–5, at least one test that exercises the production request path (not the control's isolated unit) and asserts the control fires.
[REQ-047] WHEN a security control is removed from the production wiring THEN at least one guardrail test SHALL fail.
[REQ-048] WHEN identity verification is guardrailed THEN a test SHALL assert that a self-signed/forged certificate is rejected by the real auth path.
[REQ-049] WHEN lock enforcement is guardrailed THEN a test SHALL assert that a lock terminates a live proxied session end-to-end.

### Requirement 10 — Consolidate drifted TLS/credential plumbing (P1)

#### User Story: As a maintainer, I want the security-relevant client plumbing to exist once, so that a fix or hardening applies everywhere and copies cannot drift.

#### Acceptance Criteria

[REQ-050] WHEN any component builds a TLS client configuration with CA pinning and ALPN THEN it SHALL use a single shared constructor that rejects an empty CA set and an empty client-cert chain.
[REQ-051] WHEN a client pins the cluster CA from the auth `ca/certs` response THEN it SHALL pin all currently active CA certificates, not only the first, so rotation grace periods do not break the client.
[REQ-052] WHEN a component needs the auth wire types (join, renew, CA certs, cert responses) THEN it SHALL use shared typed models rather than re-deriving the JSON shape per binary.
[REQ-053] WHEN a component reads the cluster CA at bootstrap or joins/renews THEN it SHALL use shared authclient methods rather than a hand-rolled request/parse copy.
[REQ-054] WHEN ALPN protocol identifiers are needed THEN they SHALL be referenced from the single mux crate, not re-declared as local byte literals.

### Requirement 11 — Consolidate framing and reconnect hygiene (P2)

#### User Story: As a maintainer, I want the wire-framing and reconnect logic to exist once, so that protocol changes are single-edit and behavior does not diverge.

#### Acceptance Criteria

[REQ-055] WHEN a component reads or writes the length-prefixed certificate channel header THEN it SHALL use a single shared implementation and size constant exported from the tunnel crate.
[REQ-056] WHEN a component runs a reconnect-with-backoff tunnel loop THEN it SHALL use a single shared helper with consistent backoff bounds and consistent shutdown-cancellation semantics.
[REQ-057] WHEN the backend SQL adapters (sqlite, postgres) share TTL-sweep, time-conversion, and watcher logic THEN that logic SHALL live in one shared module, with only dialect-specific SQL kept per adapter.
[REQ-058] WHEN atomic 0600 credential files are written THEN components SHALL use the single atomic writer rather than non-atomic re-implementations.

### Requirement 12 — Federation cluster scoping and administration (P1)

#### User Story: As an operator of a root cluster with attached leaf clusters, I want relays to stay scoped to the cluster that owns them while the root centrally provides SSO integrations to leaves and administers leaf configuration and resources, so that resource isolation is preserved and identity and administration are managed once from the root.

#### Acceptance Criteria

[REQ-059] WHEN a relay registers with a cluster THEN its resources SHALL be available only within that cluster, and SHALL NOT be selectable as local resources by any other cluster.
[REQ-060] WHEN a user in one cluster accesses a resource owned by another cluster THEN access SHALL traverse the federation path (leaf dials root; the destination cluster re-validates and re-issues a cluster-local certificate) rather than a direct cross-cluster relay selection.
[REQ-061] WHEN a cluster participates in federation THEN it SHALL be either a root or a leaf but not both; a root cluster SHALL NOT attach as a leaf to another root cluster.
[REQ-062] WHEN a leaf cluster attaches to a root THEN it SHALL attach to at most one root cluster; an attempt to attach a leaf to a second root SHALL be rejected.
[REQ-063] WHEN an administrator operates from the root cluster THEN the root SHALL provide administrative access to enumerate its attached leaf clusters and to configure and manage each leaf's configuration and resources.
[REQ-064] WHEN a leaf cluster receives an administrative operation THEN it SHALL accept it only from its trusted root cluster and SHALL fail closed for any other origin.
[REQ-065] WHEN users of a leaf cluster authenticate THEN the leaf SHALL use the OIDC/SSO integrations the root cluster provides to it; the root cluster SHALL make its configured OIDC/SSO integrations available to its leaf clusters.
[REQ-066] WHEN administrative operations manage leaf clusters (configuration, resources, or connectors) THEN they SHALL be implemented in shared backend cores exposed to both the CLI and the web UI, not as parallel per-interface logic.

### Requirement 13 — Relay/connector provisioning and join-token lifecycle (P1)

#### User Story: As a cluster administrator, I want to define a relay or connector in the cluster and get back a ready config plus a controllable join token, so that a new resource can register once and then rely on certificates thereafter.

#### Acceptance Criteria

[REQ-067] WHEN an administrator creates a relay or connector definition in the cluster (via CLI or web UI) THEN the system SHALL persist the definition and generate both a config file for the resource and a separate join token for its initial registration.
[REQ-068] WHEN a join token expires before it is used THEN the system SHALL allow creating a new join token for the same definition without redefining the resource.
[REQ-069] WHEN a join token is created THEN the administrator SHALL be able to set its lifetime and choose whether it is single-use or multiple-use within that lifetime.
[REQ-070] WHEN a join token is single-use THEN it SHALL become invalid after the first successful registration; WHEN it is multiple-use THEN it SHALL remain valid for repeated registrations until its lifetime expires.
[REQ-071] WHEN a join-token lifetime is requested THEN the system SHALL reject any lifetime greater than 30 days.
[REQ-072] WHEN a relay or connector has completed initial registration THEN continued connectivity SHALL depend on the certificate security model, and the system SHALL NOT require the join token to remain valid.
[REQ-073] WHEN provisioning operations run THEN they SHALL use shared backend cores exposed to both the CLI and the web UI.

### Requirement 14 — Per-application role scoping for relay access (P0)

#### User Story: As a security operator, I want each relay application gated by scoped roles that a connector must hold, so that cluster membership alone does not grant access to every relayed resource.

#### Acceptance Criteria

[REQ-074] WHEN a relay application is defined THEN it SHALL carry the role(s) required to access it (its scoped permissions), in addition to its cluster hostname, served port, and upstream resource hostname.
[REQ-075] WHEN a connector requests access to a relay application THEN access SHALL be granted only if the connector holds valid cluster membership AND its authoritative, CA-signed roles include a role permitted for that application.
[REQ-076] WHEN a connector holds valid cluster membership but lacks a permitted role for a target application THEN the system SHALL deny access to that application (fail closed).
[REQ-077] WHEN role-to-application authorization is evaluated THEN it SHALL be derived from CA-signed certificate material and never from a self-asserted request field (per Requirement 1).
[REQ-078] WHEN more than one connector holds a valid configuration and permitted role for the same relay application THEN each SHALL be allowed to access it.
[REQ-079] WHEN any relay or connector (a non-administrative actor) is authenticated THEN the system SHALL NOT expose to it any mechanism to enumerate the roles available in the cluster or the roles required by a given relay/connector application.
[REQ-080] WHEN a session to an application is established THEN the role-to-application authorization decision SHALL be enforced by the cluster control plane (the proxy/auth services) before traffic is bridged, and SHALL NOT depend on the relay or connector to be the sole or first enforcement point.
[REQ-081] WHEN a relay or connector performs its own certificate re-verification THEN that check SHALL be treated as defense-in-depth only; the system SHALL still deny access at the proxy/auth even if a relay or connector would have accepted the connection.
[REQ-082] WHEN the control-plane authorization runs THEN it SHALL apply identically to both certificate-routed access and host/SNI-based access (Requirement 16), and to both local-cluster access and the destination cluster's own enforcement on the federation path (Requirement 12).
[REQ-083] WHEN the cluster control plane cannot evaluate the authorization (e.g. the role catalog or the application definition is unavailable) THEN it SHALL deny access (fail closed), not bridge unauthorized.

### Requirement 15 — Automatic upgrades for agents and leaf services (P1)

#### User Story: As a cluster operator, I want the cluster to keep connected relays/connectors and attached leaf clusters up to date automatically, so that I do not hand-patch every resource and stay on a known-good version.

#### Acceptance Criteria

[REQ-084] WHEN a relay or connector definition has auto-upgrade enabled AND the cluster advertises a newer approved agent version THEN the agent SHALL update itself to that version and reconnect without manual intervention.
[REQ-085] WHEN a relay or connector has auto-upgrade disabled THEN the system SHALL NOT change its binary.
[REQ-086] WHEN the cluster advertises a target agent version THEN it SHALL make the corresponding binary artifact available for connected agents to retrieve.
[REQ-087] WHEN an agent retrieves an upgrade artifact THEN it SHALL verify the artifact's integrity and authenticity before applying it, and SHALL reject an artifact that fails verification.
[REQ-088] WHEN a root cluster runs a higher version than an attached leaf cluster's proxy/auth services THEN the root SHALL be able to push that version to the leaf, and the leaf SHALL apply it subject to the leaf's configured upgrade policy.
[REQ-089] WHEN an upgrade fails to apply THEN the system SHALL fail safe by continuing to run the prior version and SHALL surface the failure via audit and health.
[REQ-090] WHEN upgrade behavior is administered (enabling auto-upgrade, setting target versions, triggering a rollout) THEN it SHALL use shared backend cores exposed to both the CLI and the web UI.

### Requirement 16 — Host/SNI-based application access (P1)

#### User Story: As a user, I want to reach an application by its cluster-facing hostname, so that access is addressed by the application's name rather than requiring a per-target certificate route only.

#### Acceptance Criteria

[REQ-091] WHEN a relay application is defined THEN it SHALL include the cluster-facing hostname by which clients reach it, the served port, and the upstream resource hostname; a connector application SHALL include its cluster-facing hostname and served port.
[REQ-092] WHEN a client connects to the proxy addressing an application by its cluster-facing hostname (via TLS SNI and/or HTTP Host) THEN the proxy SHALL route the connection to a relay advertising that application, combining host-based identification with the target-aware selection of Requirement 8.
[REQ-093] WHEN no relay advertises the requested application hostname THEN the system SHALL fail with a clear error rather than misrouting.
[REQ-094] WHEN an application is accessed by host/SNI THEN per-application role scoping (Requirement 14), identity verification (Requirement 1), and live-session lock enforcement (Requirement 4) SHALL apply identically to certificate-routed access.
[REQ-095] WHEN host/SNI-based access is added THEN existing certificate-routed access SHALL continue to work (the two addressing modes coexist).

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO


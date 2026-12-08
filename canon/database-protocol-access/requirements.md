---
schema_version: 1
id: OKF-J4E8TJYVRDP6
type: requirement
---

# Requirements Document

## Problem

An infrastructure engineer should be able to use an ordinary database client against a protected
database without receiving a long-lived database password, opening an inbound network path, or
losing the identity, audit, and revocation guarantees they receive for SSH and Kubernetes access.

### Priority and delivery boundaries

- **Must-have:** PostgreSQL wire protocol, native clients, database-scoped authorization,
  certificate-backed access, structured audit evidence, live revocation, HA-safe session handling,
  and fail-closed security behavior.
- **Should-have:** MySQL wire protocol with equivalent identity, authorization, audit, and
  revocation guarantees after the shared framework and PostgreSQL path are proven.
- **Nice-to-have / deferred:** SQL Server, Oracle, MongoDB, Redis, query blocking, data masking,
  database discovery, database administration UI beyond resource configuration, and desktop
  protocols such as RDP or VNC.

### Success criteria

- A new evaluator can use an unmodified PostgreSQL client through PathWarden while the database
  remains reachable only through an outbound-connected relay.
- Every accepted or denied database connection is attributable to a PathWarden identity and
  resource, and supported database activity produces structured, secret-safe audit evidence.
- Locking an identity prevents new database sessions and terminates its active sessions.
- PostgreSQL support does not weaken existing app, SSH, Kubernetes, tunnel, or single-port ingress
  behavior.
- The shared framework can add MySQL without duplicating identity, authorization, session,
  revocation, or audit policy.

## Requirements

### Requirement 1 — PostgreSQL native-client access [Must]

#### User Story: As an infrastructure engineer, I want to connect with an ordinary PostgreSQL client, so that adopting PathWarden does not require a proprietary database client or application rewrite.

#### Acceptance Criteria

[REQ-286] WHEN an authenticated user starts a PostgreSQL session for an authorized database resource THEN the system SHALL provide a loopback-only local endpoint that accepts PostgreSQL wire-protocol v3 clients and carries the session through the PathWarden ingress and outbound relay path.
[REQ-287] WHEN `psql`, libpq, pgx, JDBC, or another conforming PostgreSQL v3 client uses the local endpoint THEN the system SHALL preserve protocol behavior required for startup, TLS negotiation, simple queries, extended queries, prepared statements, transactions, `COPY`, asynchronous notices, and clean connection termination.
[REQ-288] WHEN a PostgreSQL client requests cancellation of an active query THEN the system SHALL route the cancellation to the correct authorized upstream session without exposing or accepting another session's cancellation identity.
[REQ-289] IF the requested database resource does not declare PostgreSQL support THEN the system SHALL reject the session before any upstream connection is opened.
[REQ-290] WHEN the local client endpoint is created THEN the system SHALL bind it to loopback by default and SHALL NOT expose it on a non-loopback interface without an explicit operator-controlled override.

### Requirement 2 — PathWarden identity and database-scoped authorization [Must]

#### User Story: As a security administrator, I want database access authorized from the user's short-lived PathWarden identity, so that a client cannot self-assert a database role, username, or resource.

#### Acceptance Criteria

[REQ-291] WHEN a database session is requested THEN the system SHALL derive the human or machine identity, roles, traits, expiry, lock generation, and target resource from verified PathWarden credential material rather than from client-supplied database fields.
[REQ-292] WHEN authorization is evaluated THEN the system SHALL require an explicit allow for the target database resource and database-connect action, with absence, backend error, or ambiguous policy resulting in denial.
[REQ-293] IF an operator configures an allowed database-name or upstream-user mapping THEN the system SHALL derive the effective mapping from trusted resource configuration and verified identity traits.
[REQ-294] IF the native client requests a database name or username outside the authorized mapping THEN the system SHALL reject the session before forwarding authentication or query traffic upstream.
[REQ-295] WHEN a database session is established THEN the relay SHALL independently verify the signed PathWarden session identity and authorized target before dialing the database upstream.

### Requirement 3 — Short-lived upstream database authentication [Must]

#### User Story: As an operator, I want database sessions established without distributing long-lived upstream passwords to users, so that PathWarden does not become another credential vault.

#### Acceptance Criteria

[REQ-296] WHEN PathWarden establishes a PostgreSQL upstream session THEN the system SHALL use an operator-configured certificate-based or otherwise short-lived authentication method whose credential lifetime does not exceed the PathWarden database session lifetime.
[REQ-297] WHEN upstream credential material is generated or loaded THEN the system SHALL keep it out of CLI output, environment diagnostics, audit events, session recordings, and user-accessible files.
[REQ-298] IF a database resource can only be reached by releasing a reusable upstream password to the end user THEN the system SHALL reject that configuration as unsupported by this feature.
[REQ-299] IF upstream TLS verification fails, a certificate is expired, or the configured database identity cannot be proven THEN the system SHALL fail closed without retrying over plaintext.
[REQ-300] WHEN a session ends or credential expiry is reached THEN the system SHALL stop using the session-specific upstream credential and SHALL NOT persist it as a reusable user credential.

### Requirement 4 — Protocol-aware PostgreSQL audit evidence [Must]

#### User Story: As an auditor or incident responder, I want structured database activity attributed to a verified identity, so that I can reconstruct who connected and what class of database activity occurred without relying on editable client logs.

#### Acceptance Criteria

[REQ-301] WHEN a PostgreSQL connection is requested, accepted, denied, terminated, cancelled, or fails THEN the system SHALL emit a structured audit event containing the PathWarden identity, database resource, requested database, effective upstream identity, session identifier, outcome, reason code, and timestamp.
[REQ-302] WHEN a supported PostgreSQL command completes THEN the system SHALL emit a structured activity event containing the session identifier, command class, transaction state when observable, success or failure, duration, and affected-row count when the protocol exposes it.
[REQ-303] WHEN statement-text capture is disabled THEN the system SHALL record a stable statement fingerprint and command class without recording literal query text or bind values.
[REQ-304] IF an operator explicitly enables statement-text capture for a resource THEN the system SHALL apply configured size limits and redaction before persistence and SHALL continue to exclude bind values, passwords, authentication payloads, TLS material, and other designated secrets.
[REQ-305] WHEN an unknown, malformed, oversized, or unsupported protocol message is received THEN the system SHALL emit a bounded diagnostic event and close or safely pass through the session according to a documented fail-closed compatibility policy, without logging the raw payload.
[REQ-306] WHEN audit persistence is unavailable or returns an error for an event required by policy THEN the system SHALL deny creation of a new database session rather than create unaudited privileged access.

### Requirement 5 — Database session evidence and playback model [Must]

#### User Story: As a compliance reviewer, I want database sessions represented in the existing recording system, so that SSH, Kubernetes, application, and database evidence share retention, integrity, and access-control behavior.

#### Acceptance Criteria

[REQ-307] WHEN a database session is accepted THEN the system SHALL create a session record governed by the existing recording retention, integrity, authorization, and deletion policies.
[REQ-308] WHEN protocol-aware database activity is recorded THEN the system SHALL store a structured event timeline rather than an indiscriminate byte-for-byte capture of authentication and query payloads.
[REQ-309] WHEN an authorized reviewer reads a database session record THEN the system SHALL present connection lifecycle, command classes, timing, outcomes, and any explicitly enabled redacted statement text in chronological order.
[REQ-310] IF a reviewer lacks permission to read session recordings for the database resource THEN the system SHALL deny both metadata and content access without revealing statement or identity data.
[REQ-311] WHEN tamper-evident recording support is enabled THEN database session events SHALL participate in the same hash-chain and checkpoint verification model as other PathWarden session evidence.

### Requirement 6 — Locks, expiry, and session termination [Must]

#### User Story: As an incident responder, I want database access revoked as quickly as SSH and Kubernetes access, so that locking a compromised identity stops both new and active database use.

#### Acceptance Criteria

[REQ-312] WHEN an identity or database resource is locked THEN the system SHALL reject subsequent database session creation for that identity or resource.
[REQ-313] WHEN a relevant live lock or revocation event is received THEN the system SHALL terminate matching active database sessions and emit an attributed termination event.
[REQ-314] WHEN the PathWarden database credential or authorized session TTL expires THEN the system SHALL terminate the database session no later than the existing bounded revocation interval.
[REQ-315] IF cross-instance revocation delivery is unavailable in multi-instance mode THEN the system SHALL fail readiness or deny new sessions rather than advertise revocation guarantees it cannot meet.
[REQ-316] WHEN the client, proxy, relay, or upstream disconnects unexpectedly THEN the system SHALL close the remaining session legs and release all associated session state.

### Requirement 7 — Resource configuration and operator controls [Must]

#### User Story: As an operator, I want database resources configured explicitly and validated before use, so that insecure protocol or TLS settings cannot silently enter production.

#### Acceptance Criteria

[REQ-317] WHEN an operator creates a database resource THEN the system SHALL require a stable resource name, protocol, relay route, upstream address, TLS policy, upstream identity mapping, and allowed database-name policy.
[REQ-318] WHEN database configuration is submitted through any supported administrative interface THEN the system SHALL apply one shared validation and authorization implementation.
[REQ-319] IF a configuration disables upstream TLS verification, contains an unsupported authentication mode, embeds a reusable user password, or grants an unconstrained identity mapping THEN the system SHALL reject it with a specific validation error.
[REQ-320] WHEN a database resource changes in a way that affects authorization, routing, TLS, or identity mapping THEN the system SHALL apply the change to new sessions and SHALL define whether existing sessions are terminated or allowed to drain.
[REQ-321] WHEN a database resource is deleted or disabled THEN the system SHALL deny new sessions and terminate or drain existing sessions according to the configured security policy.

### Requirement 8 — Reliability, backpressure, and compatibility [Must]

#### User Story: As an operator, I want database proxying to remain bounded and observable under load, so that a slow client, large result set, or malformed message cannot exhaust the control plane.

#### Acceptance Criteria

[REQ-322] WHILE a database session transfers requests or results THEN the system SHALL stream data with bounded buffering and backpressure rather than loading complete queries, `COPY` streams, or result sets into memory.
[REQ-323] IF a protocol frame exceeds configured safety limits THEN the system SHALL terminate the affected session with a bounded error and SHALL NOT allocate memory proportional to an untrusted declared size.
[REQ-324] WHEN a proxy or relay shuts down gracefully THEN the system SHALL stop accepting new database sessions and drain or terminate active sessions within the existing shutdown budget.
[REQ-325] WHEN database access runs in multi-instance mode THEN session ownership, lock delivery, audit persistence, and recording persistence SHALL preserve the same guarantees as single-instance mode.
[REQ-326] WHEN database access is enabled THEN existing app, SSH, Kubernetes, auth, web, and tunnel protocol conformance tests SHALL continue to pass without altered public behavior.
[REQ-327] WHEN protocol support is declared production-ready THEN a repeatable compatibility suite SHALL pass against the currently supported PostgreSQL server versions and representative native clients.

### Requirement 9 — Database-specific observability [Must]

#### User Story: As an operator, I want health and metrics for database access without sensitive data, so that I can diagnose availability and capacity without exposing queries or credentials.

#### Acceptance Criteria

[REQ-328] WHEN database sessions are attempted THEN the system SHALL expose bounded metrics for active sessions, accepted and denied connections, setup failures, terminations, bytes transferred, command classes, and duration distributions by protocol and resource.
[REQ-329] WHEN metrics or health information is emitted THEN the system SHALL NOT include usernames, database names classified as sensitive, query text, bind values, credentials, or unbounded labels.
[REQ-330] IF the database protocol handler, audit dependency, recording dependency, or revocation dependency cannot uphold its required guarantee THEN the system SHALL report degraded or not-ready status according to the affected failure mode.

### Requirement 10 — MySQL protocol milestone [Should]

#### User Story: As an infrastructure engineer, I want the same access model for MySQL, so that teams with mixed PostgreSQL and MySQL estates do not need a second privileged-access product.

#### Acceptance Criteria

[REQ-331] WHEN the PostgreSQL framework and security invariants are proven THEN the system SHALL support MySQL clients through the same local-endpoint, single-ingress, outbound-relay topology without changing the PathWarden identity model.
[REQ-332] WHEN an unmodified MySQL CLI or conforming driver connects THEN the system SHALL preserve required handshake, TLS negotiation, capability negotiation, prepared-statement, transaction, result, error, and clean-termination behavior for the declared supported MySQL protocol versions.
[REQ-333] WHEN MySQL access is authorized, audited, recorded, revoked, observed, or configured THEN the system SHALL provide guarantees equivalent to Requirements 2 through 9.
[REQ-334] IF a MySQL authentication plugin cannot meet the short-lived, non-vaulted authentication requirement THEN the system SHALL reject that plugin or configuration rather than weaken Requirement 3.
[REQ-335] WHEN MySQL support is declared production-ready THEN a repeatable compatibility suite SHALL pass against the currently supported MySQL server versions and representative native clients.

### Requirement 11 — Shared protocol framework [Should]

#### User Story: As a maintainer, I want database protocols to share security and lifecycle machinery, so that adding MySQL or a later database does not duplicate or drift from PostgreSQL guarantees.

#### Acceptance Criteria

[REQ-336] WHEN a database protocol implementation starts or ends a session THEN the system SHALL use shared identity, authorization, resource resolution, audit, recording, revocation, metrics, and lifecycle interfaces.
[REQ-337] WHEN a protocol-specific parser emits activity THEN the system SHALL translate it into a bounded common database activity model before audit or recording persistence.
[REQ-338] IF a new database protocol cannot express a required common security invariant THEN the system SHALL require an explicit reviewed exception or remain unsupported.
[REQ-339] WHEN PostgreSQL and MySQL conformance tests exercise equivalent lifecycle events THEN the shared framework SHALL produce equivalent authorization, audit, revocation, and secret-redaction outcomes.

### Requirement 12 — Commercial and product-boundary invariants [Must]

#### User Story: As an evaluator, I want protocol support to follow PathWarden's no-capability-gating promise, so that choosing a database protocol does not create a future compliance or SSO paywall.

#### Acceptance Criteria

[REQ-340] WHEN PostgreSQL or MySQL protocol support is released THEN the complete protocol capability SHALL be available in the Community product without a human-user, database, query, cluster, or resource capability cap.
[REQ-341] IF paid subscriptions are offered THEN they SHALL gate only vendor accountability, supported maintenance, operations, or attestation and SHALL NOT gate database connectivity, protocol-aware audit, recording, MFA, HA, or authorization capability.
[REQ-342] WHEN product comparison material describes database support THEN it SHALL distinguish raw TCP tunnelling, candidate protocol support, and production-ready protocol support without claiming parity before the applicable compatibility and security suites pass.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO


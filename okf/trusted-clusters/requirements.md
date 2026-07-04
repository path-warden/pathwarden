---
type: "API Reference"
title: "Requirements Document"
description: "Pathwarden today is a singlecluster access proxy: one pathwardserver is the CA, the join authority, the RBAC arbiter, and the single ALPN ingress that fronts a pool of relays and c"
resource: "trusted-clusters/requirements.md"
tags:
  - "trusted"
  - "clusters"
  - "requirements"
  - "document"
  - "introduction"
  - "glossary"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> WHEN a root admin opens the console THEN the system SHALL provide a view listing remote clusters (leaves) with name, enabled state, tunnel status (online/offline), and last-seen time.

## Introduction

Pathwarden today is a single-cluster access proxy: one `pathward-server` is the CA, the
join authority, the RBAC arbiter, and the single ALPN ingress that fronts a pool of relays
and connectors. This feature adds a **root–leaf cluster topology** — a federated trust
relationship equivalent to Teleport's Trusted Clusters — so that an organization can run
multiple independently-administered Pathwarden clusters while letting users who authenticate
to a **root** cluster reach resources hosted by **leaf** clusters.

The model is deliberately asymmetric and leaf-initiated, matching the established Teleport
semantics:

- **Root** is the identity hub. Users authenticate only to root and carry a root-signed
  certificate everywhere. Root owns the user CA, the user/web-login database, and the
  registry of leaf relationships.
- **Leaf** owns its own resources (apps, SSH hosts, Kube clusters) and its own host CA. A
  leaf trusts root's user CA so it can validate root-signed user certs, but it never issues
  user certs and never trusts a leaf-signed cert for root access. The leaf admin decides —
  via a **role map** — how root roles translate into local leaf roles, and root cannot
  override that mapping.
- A **leaf dials out to root** to establish a persistent reverse tunnel (NAT traversal),
  reusing Pathwarden's existing ALPN-muxed SSH-over-TLS tunnel transport. Root opens
  channels across that tunnel to route a root user's request into the leaf.

This reuses existing primitives wherever possible: the ALPN single-port ingress
(`crates/mux`), the reverse-tunnel transport and `RelayPool` (`crates/tunnel`), the
multi-key CA with graceful rotation (`crates/ca`), the deny-by-default RBAC engine
(`crates/rbac`), the `Backend` keyspace, the custom-OID certificate identity model
(`crates/identity`), and the admin console (`services/webadmin`). It introduces new backend
entity types (trusted-cluster and remote-cluster records, exchanged CAs, role maps), a new
join-token type, a new `RouteToCluster` certificate extension, a role-mapping transform in
the authorization path, and admin/CLI surfaces to manage the relationship.

### Glossary

- **Root cluster** — the cluster users authenticate to; issues user certs; holds the registry
  of connected leaves (one *remote-cluster* record per leaf).
- **Leaf cluster** — a subordinate cluster that trusts a root; holds one *trusted-cluster*
  record per root it trusts, plus the role map for that root.
- **Trusted-cluster record** — leaf-side configuration naming a root, its addresses, the
  enabled flag, and the role map. Creating it triggers the join handshake.
- **Remote-cluster record** — root-side record of a connected leaf, its exchanged host CA,
  enabled flag, and live tunnel status.
- **Role map** — leaf-owned table mapping root role-name patterns to lists of local leaf role
  names.
- **CA exchange** — the swap of CA public certificates performed during the join handshake:
  root → leaf sends root's user CA and host CA; leaf → root sends leaf's host CA.

## Requirements

### Requirement 1 — Issue and manage trusted-cluster join tokens (root side) [must]

**User Story:** As a root-cluster administrator, I want to mint a single-use join token
scoped to establishing a trusted-cluster relationship, so that a leaf admin can bootstrap
trust without me having to share long-lived credentials.

#### Acceptance Criteria

1. WHEN a root admin requests a new trusted-cluster join token via the admin API or
   `pathwardctl` THEN the system SHALL create a single-use token of a distinct
   `trusted_cluster` kind, persisted with the existing single-use semantics
   (`Backend::create` insert-if-absent, SHA-256 hash key), and return the plaintext token
   exactly once.
2. WHEN a trusted-cluster token is presented to any join path other than the trusted-cluster
   handshake (e.g. a node, bot, or relay join) THEN the system SHALL reject it as an invalid
   token kind.
3. WHEN a trusted-cluster token has already been consumed by a successful handshake THEN the
   system SHALL reject any subsequent presentation of the same token.
4. WHEN a trusted-cluster token is created with a TTL THEN the system SHALL reject the token
   after the TTL elapses even if never used.
5. IF token verification fails for any reason THEN the system SHALL respond with a generic
   failure and SHALL NOT reveal whether the token was unknown, expired, or already consumed.
6. The system SHALL NOT log, audit, or render the plaintext token value anywhere; only a
   non-reversible identifier (e.g. the hash prefix) MAY be recorded.

### Requirement 2 — Establish trust from the leaf (join handshake + CA exchange) [must]

**User Story:** As a leaf-cluster administrator, I want to create a trusted-cluster resource
on my cluster that points at a root and carries the join token, so that my cluster connects
to the root and the two clusters exchange the CA material needed for federated access.

#### Acceptance Criteria

1. WHEN a leaf admin creates a trusted-cluster record (name, `root_proxy_addr`,
   `tunnel_addr`, `token`, `enabled: true`, `role_map`) THEN the leaf SHALL initiate an
   outbound handshake to the root's proxy address.
2. WHEN the leaf initiates the handshake THEN it SHALL first obtain and pin the root's CA
   bundle (via the existing public `GET /auth/v1/ca/certs`, TOFU or pre-pinned) before
   completing any authenticated exchange, so subsequent traffic is verified.
3. WHEN the handshake succeeds THEN the two clusters SHALL exchange CA public certificates:
   the root SHALL provide its **user CA** and **host CA** public certs to the leaf, and the
   leaf SHALL provide its **host CA** public cert to the root. The leaf SHALL NOT send its
   user CA to the root.
4. WHEN the CA exchange completes THEN the leaf SHALL persist root's user CA and host CA in a
   trusted-CA keyspace keyed by root cluster name, and the root SHALL persist a
   remote-cluster record containing the leaf's host CA and `enabled: true`.
5. WHEN the handshake completes THEN the root SHALL consume the single-use token
   (Requirement 1.3).
6. IF the handshake fails (bad token, network failure, CA fetch failure, name collision with
   an existing trusted/remote cluster) THEN the system SHALL NOT persist a partial trust
   record, SHALL return a clear error to the leaf admin, and SHALL leave both clusters in
   their prior state.
7. WHEN a trusted-cluster or remote-cluster record is created THEN the system SHALL write an
   audit event recording the cluster names and outcome, without any secret material.
8. IF either cluster's CA keys are ephemeral (not persisted across restarts) THEN the system
   SHALL refuse to establish the trust relationship and SHALL return an error directing the
   operator to configure persistent CA keys (see Requirement 14).

### Requirement 3 — Persistent reverse tunnel from leaf to root [must]

**User Story:** As an operator, I want the leaf to maintain an outbound reverse tunnel to the
root so that root can route user requests into leaf resources even when the leaf is behind
NAT and cannot accept inbound connections.

#### Acceptance Criteria

1. WHEN a trusted-cluster record is enabled THEN the leaf SHALL dial the root's
   `tunnel_addr` using the existing ALPN tunnel protocol (`pathward-tunnel-tls`) and present
   a certificate signed by the leaf's host CA.
2. WHEN the leaf connects THEN the root SHALL verify the leaf's certificate against the
   leaf host CA stored in the remote-cluster record (mutual TLS) and SHALL reject any
   tunnel whose certificate does not chain to a known, enabled remote cluster.
3. WHEN a leaf tunnel is established THEN the root SHALL register it in the relay pool under a
   namespaced identifier that distinguishes a leaf cluster from an ordinary relay (e.g. a
   `leaf/<cluster>` prefix), so cross-cluster routing can find it.
4. WHEN the tunnel drops THEN the leaf SHALL automatically attempt to reconnect using bounded
   exponential backoff, and the root SHALL mark the remote cluster's tunnel status as
   offline until reconnection.
5. WHEN no tunnel has been seen for a configurable staleness window THEN the root SHALL report
   the remote cluster as `offline`/`unavailable` in its status surfaces.
6. WHILE a tunnel is established THE system SHALL keep it alive with periodic keepalives and
   SHALL treat a keepalive timeout as a dropped tunnel.
7. IF a remote cluster is disabled or deleted THEN the root SHALL refuse new tunnel
   connections for it and SHALL close any existing tunnel (see Requirement 7).

### Requirement 4 — Leaf-owned role mapping [must]

**User Story:** As a leaf-cluster administrator, I want to define how root roles map to my
local roles, so that I retain full control over what root users can do on my cluster and a
root admin cannot escalate privileges on my cluster unilaterally.

#### Acceptance Criteria

1. The trusted-cluster record SHALL contain a `role_map`: an ordered list of entries, each
   with a `remote` role-name pattern and a `local` list of leaf-local role names.
2. WHEN a root user's certificate is evaluated on the leaf THEN the system SHALL translate the
   certificate's root role names into local role names by applying every matching `role_map`
   entry and taking the union of the resulting local roles.
3. WHEN a root role name matches no `role_map` entry THEN that root role SHALL grant no local
   access (it is dropped).
4. WHEN a mapped `local` role name does not exist in the leaf's role catalog THEN the system
   SHALL ignore that name (no access granted) and SHALL NOT error the whole request.
5. WHEN the mapped set of local roles is empty THEN the leaf SHALL deny access by default.
6. WHEN role-map patterns are evaluated THEN matching SHALL be deterministic and documented
   (e.g. exact match plus `*` glob); two administrators reading the map SHALL predict the
   same result.
7. The role map SHALL be editable at runtime (leaf side) and SHALL take effect on the next
   authorization decision without a restart, consistent with the existing
   runtime-editable-roles behavior.
8. The system SHALL NOT allow the root cluster to modify a leaf's role map.

### Requirement 5 — Cross-cluster access flow at request time [must]

**User Story:** As a user authenticated to the root cluster, I want to access a resource that
lives in a leaf cluster, so that I have one identity and one login across all federated
clusters.

#### Acceptance Criteria

1. WHEN a root user requests access targeting a named leaf cluster (CLI `--cluster=<leaf>` or
   web cluster selector) THEN the root SHALL issue a short-lived certificate, signed by
   root's user CA, that carries the user's roles and traits and a new `RouteToCluster`
   extension naming the target leaf.
2. WHEN the root issues a cross-cluster certificate THEN the certificate's TTL SHALL be capped
   to no more than the remaining session lifetime and the existing TTL caps.
3. WHEN the root receives a request bearing a `RouteToCluster` for a leaf THEN it SHALL look
   up the leaf's reverse tunnel in the relay pool and bridge the connection over an SSH
   channel on that tunnel; IF no live tunnel exists THEN it SHALL fail with a clear
   "cluster unavailable" error.
4. WHEN the leaf receives the bridged connection THEN it SHALL validate the user certificate
   against the stored root **user CA**, extract the root roles, apply the role map
   (Requirement 4), and run the leaf's RBAC against the resulting local roles for the
   specific resource and action.
5. WHEN leaf authorization succeeds THEN the leaf SHALL bridge the connection to the target
   resource via its own relay pool exactly as for a local user.
6. WHEN leaf authorization fails THEN the leaf SHALL deny with the existing access-denied
   semantics and SHALL write a leaf-side audit event.
7. IF a root-side role gate (cluster selector, Requirement 8) forbids the user from routing to
   the named leaf THEN the root SHALL refuse to bridge the request and SHALL NOT open a
   tunnel channel.
8. WHEN a cross-cluster session is established THEN both root (cert issuance + routing) and
   leaf (resource access) SHALL each write audit events for their portion.

### Requirement 6 — Cross-cluster resource enumeration [should]

**User Story:** As a root user, I want to list the resources I can reach in a selected leaf
cluster, so that I can discover what is available without manual knowledge of leaf inventory.

#### Acceptance Criteria

1. WHEN a root user lists resources for a selected leaf THEN the root SHALL forward the list
   request over the reverse tunnel to the leaf rather than answering from a root-side cache.
2. WHEN the leaf receives a forwarded list request THEN it SHALL apply role mapping and RBAC
   and return only the resources the mapped local roles permit the user to see.
3. WHEN a leaf is offline THEN a list request for that leaf SHALL return a clear
   "cluster unavailable" result rather than an empty list that implies "no resources".
4. The root SHALL NOT expose leaf resources that the leaf's RBAC would hide from the user.

### Requirement 7 — Trust lifecycle: enable, disable, revoke [must]

**User Story:** As an administrator of either cluster, I want to disable or revoke a trust
relationship, so that I can cut off cross-cluster access promptly when a relationship ends or
is compromised.

#### Acceptance Criteria

1. WHEN a leaf admin deletes a trusted-cluster record THEN the leaf SHALL close its outbound
   tunnel, stop trusting that root's user CA for new requests, and stop reconnecting.
2. WHEN a root admin disables or deletes a remote-cluster record THEN the root SHALL close any
   existing tunnel for that leaf, refuse new tunnels, and refuse to route any
   `RouteToCluster` request to that leaf.
3. WHEN a trusted-cluster record is set to `enabled: false` THEN the leaf SHALL tear down the
   tunnel but SHALL retain the record and CA material so it can be re-enabled without a new
   token.
4. WHEN trust is revoked on either side THEN in-flight cross-cluster sessions SHALL be
   terminated within the same bound as the existing lock-kill behavior.
5. WHEN any enable/disable/revoke action occurs THEN the system SHALL write an audit event.
6. The system SHALL NOT require a server restart to enable, disable, or revoke a trust
   relationship.

### Requirement 8 — Root-side cluster access gating [should]

**User Story:** As a root-cluster administrator, I want to control which users may route to
which leaf clusters, so that the root provides a first gate before the leaf's own RBAC.

#### Acceptance Criteria

1. The RBAC model SHALL support gating access to a leaf cluster as a resource (a new
   cluster-scoped resource kind or label selector) so a root role can permit or deny routing
   to specific leaves.
2. WHEN a root user requests routing to a leaf for which no root role grants cluster access
   THEN the root SHALL deny the request before issuing a `RouteToCluster` cert or opening a
   tunnel channel.
3. WHEN root cluster gating denies a request THEN the system SHALL deny by default (absence of
   an allow rule denies) consistent with the existing deny-by-default engine.
4. Root-side gating SHALL be independent of and additional to leaf-side role mapping; both
   gates SHALL pass for access to succeed.

### Requirement 9 — CA rotation across the trust boundary [should]

**User Story:** As an operator rotating a CA, I want federated trust to survive the rotation,
so that cross-cluster access is not interrupted and stale keys do not linger.

#### Acceptance Criteria

1. WHEN the root rotates its user CA THEN it SHALL propagate the new user CA public cert to
   every connected, enabled leaf over the existing tunnel, and the leaf SHALL add it to its
   trusted root-user-CA set.
2. WHEN the leaf rotates its host CA THEN it SHALL advertise the new host CA to the root, and
   the root SHALL update the remote-cluster record's stored host CA.
3. WHILE a rotation grace period is in effect THE system SHALL trust both the old and new CA
   keys, consistent with the existing multi-key `ca_certs` newest-first behavior, so
   certificates issued under either key validate.
4. IF a leaf is offline during a root CA rotation THEN the leaf SHALL continue to trust the
   previously stored CA until it reconnects and receives the update, and SHALL NOT lose trust
   silently.
5. The propagation of rotated CA material SHALL NOT transmit any private key; only public
   certificates SHALL cross the boundary.

### Requirement 10 — Admin console surface for trusted clusters [should]

**User Story:** As an administrator, I want to view and manage trusted-cluster relationships
in the web console, so that I can operate federation without using the CLI.

#### Acceptance Criteria

1. WHEN a root admin opens the console THEN the system SHALL provide a view listing remote
   clusters (leaves) with name, enabled state, tunnel status (online/offline), and last-seen
   time.
2. WHEN a leaf admin opens the console THEN the system SHALL provide a view listing
   trusted clusters (roots) with name, enabled state, addresses, tunnel status, and the role
   map.
3. WHEN a root admin mints a trusted-cluster join token in the console THEN the system SHALL
   display the plaintext token exactly once and never store or re-display it.
4. WHEN an admin enables, disables, or deletes a relationship in the console THEN the action
   SHALL be admin-role gated, CSRF-protected, and audited, consistent with every other
   console mutation.
5. The console SHALL NOT render any secret material (tokens, private keys) beyond the
   one-time token display in 10.3.

### Requirement 11 — CLI support for trusted clusters [should]

**User Story:** As an administrator and as a user, I want CLI commands to manage and use
trusted clusters, so that federation is scriptable and usable from the terminal.

#### Acceptance Criteria

1. WHEN a root admin runs the `pathwardctl` trusted-cluster token command THEN the CLI SHALL
   create a single-use trusted-cluster token and print it once.
2. WHEN a leaf admin applies a trusted-cluster resource via the CLI THEN the CLI SHALL trigger
   the join handshake (Requirement 2) and report success or a clear failure.
3. WHEN an admin lists trusted/remote clusters via the CLI THEN the CLI SHALL show the same
   status fields as the console (Requirement 10.1–10.2).
4. WHEN a user runs the `pathward` access command with `--cluster=<leaf>` THEN the CLI SHALL
   request a `RouteToCluster` certificate and access the leaf resource via the cross-cluster
   flow (Requirement 5).
5. IF a user targets a `--cluster` that is unknown or offline THEN the CLI SHALL print a clear
   error distinguishing "unknown cluster" from "cluster offline".

### Requirement 12 — Trust is strictly one-directional [must]

**User Story:** As a security-conscious operator, I want the trust relationship to be
asymmetric, so that trusting a root for user identity never grants leaf users access to root
resources.

#### Acceptance Criteria

1. The root SHALL NOT trust leaf-signed user certificates for any access decision; the root
   SHALL only store the leaf's **host CA** (for tunnel authentication), never a leaf user CA.
2. WHEN a certificate signed by a leaf's user CA is presented to the root for resource access
   THEN the root SHALL reject it as unauthenticated.
3. The leaf SHALL store root's user CA only for validating root-signed user certs routed over
   the trust boundary, and SHALL NOT treat root as able to enumerate or mutate leaf
   configuration beyond CA-rotation propagation (Requirement 9) and routed user requests.
4. A user authenticated only to a leaf SHALL gain no access to root resources by virtue of the
   trust relationship.

### Requirement 13 — Security, safety, and non-regression constraints [must]

**User Story:** As a maintainer, I want this feature to uphold the project's existing safety
and security invariants, so that federation does not weaken the system.

#### Acceptance Criteria

1. All new non-test Rust code SHALL contain no `unwrap()`, `expect()`, or `panic!`, SHALL keep
   `#![forbid(unsafe_code)]`, and SHALL pass `scripts/check-no-panic.sh` and clippy cleanly.
2. The system SHALL never log or audit secret material (join tokens, private keys, sealed key
   bytes); only non-reversible identifiers MAY be recorded.
3. All new authentication and authorization decisions SHALL be fail-closed: a backend error,
   missing CA, unknown cluster, or unparseable certificate SHALL result in denial, not
   allowance.
4. Identity SHALL continue to be derived only from the certificate (custom OIDs / subject),
   never from request bodies, including for the new `RouteToCluster` extension.
5. New backend entity types (trusted-cluster, remote-cluster, exchanged CAs, role maps, tokens)
   SHALL use the existing `Backend` keyspace conventions and atomic primitives
   (`create`/`compare_and_swap`) to avoid TOCTOU races on trust establishment and revocation.
6. The feature SHALL be additive: with no trusted-cluster or remote-cluster records present,
   single-cluster behavior SHALL be unchanged and no new ports or always-on outbound
   connections SHALL be introduced.
7. New behavior SHALL be covered by tests following the project's TDD cadence, including the
   handshake/CA-exchange path, role-map translation (with mutation-style boundary cases:
   no match, empty result, unknown local role), revocation tear-down, and fail-closed paths.

### Requirement 14 — Persistent CA keys as the default; required for trusted clusters [must]

**User Story:** As an operator, I want CA keys to persist across restarts by default in
production, so that federated trust (which depends on each cluster's stored copy of the
other's CA) does not silently break when a server restarts and regenerates an ephemeral CA.

#### Background

Today the CA `Encryptor` derives its sealing key from `PATHWARD_ENCRYPTION_KEY`; if that env
var is unset it generates an **ephemeral** key, so sealed CA keys become unreadable after a
restart and the CA effectively regenerates. In a single cluster this only invalidates live
sessions; across a trust boundary it invalidates every leaf's stored copy of root's user CA
(and root's stored copy of the leaf host CA), breaking cross-cluster access until a manual
re-exchange. Federation therefore requires durable CA keys.

#### Acceptance Criteria

1. WHEN the server starts without an explicit non-production flag THEN it SHALL require a
   persistent CA-key configuration (a provided `PATHWARD_ENCRYPTION_KEY` or an equivalent
   persistent key source) and SHALL refuse to start with an ephemeral key.
2. WHEN the server is started with an explicit non-production / development flag (e.g.
   `--dev` or `PATHWARD_DEV=true`) THEN it MAY generate an ephemeral CA key, and SHALL emit a
   clear warning that CA keys are ephemeral and trusted clusters cannot be enabled.
3. WHEN CA keys are ephemeral THEN the system SHALL refuse to create or enable any
   trusted-cluster or remote-cluster relationship (Requirement 2.8) and SHALL state the
   ephemeral CA as the reason.
4. WHEN the server determines whether its CA keys are persistent THEN that determination SHALL
   be exposed to the trust-establishment code path so the precondition in 14.3 is enforced at
   runtime, not merely documented.
5. The non-production flag SHALL default to off, so the secure (persistent) behavior is the
   default and a deployment must explicitly opt into ephemeral keys.
6. The system SHALL NOT log, audit, or render the value of `PATHWARD_ENCRYPTION_KEY` or any
   derived key material; it MAY record only whether the key source is persistent or ephemeral.
7. Existing development and test workflows SHALL remain usable by setting the non-production
   flag, so this requirement does not break local iteration.
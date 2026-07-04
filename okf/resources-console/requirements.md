---
type: "API Reference"
title: "Requirements Document"
description: "The pathwarden admin console (SvelteKit, served at /web from the pathwardserver binary) today exposes flat, readmostly sidebar pages for Relays, Connectors (SSO/OIDC), Pathways, Re"
resource: "resources-console/requirements.md"
tags:
  - "resources"
  - "console"
  - "requirements"
  - "document"
  - "introduction"
timestamp: "2026-06-30T22:30:32Z"
---
# Requirements Document

> [!summary]
> WHEN operations are unified THEN existing externally-observable behavior (HTTP status codes, response shapes consumed by the SPA, CLI output) SHALL be preserved unless a deliberate convergence is...

## Introduction

The pathwarden admin console (SvelteKit, served at `/web` from the `pathward-server` binary) today
exposes flat, read-mostly sidebar pages for Relays, Connectors (SSO/OIDC), Pathways, Remote clusters,
and Trusted clusters. Administrators have no way to **provision** new infrastructure from the
console: relay join tokens are static (one shared `PATHWARD_JOIN_TOKEN`), there is no create form for
pathways, and the remote-cluster mint flow returns only a raw token without the surrounding leaf
configuration.

This feature reorganizes the console around a single **Resources** area and adds guided creation
flows. A new "Resources" sidebar parent presents a summary of how many Relays, Connectors, Pathways,
and Remote Clusters are connected to the current cluster, and expands to four child pages — one per
resource type — each showing the existing table view. The Relays, Pathways, and Remote Clusters pages
each gain a creation flow that **stores the required state in the cluster** and returns the artifacts
an operator needs to bring the new resource online: a generated YAML config file and, where
applicable, a join token whose validity timeframe the operator selects.

Two clarifications from scoping shape the work:

- **"Connectors" means connector *agents* (bots)** — the pathwarden agents that join the cluster and
  forward apps (persisted at `/bots/<name>`) — **not** the existing SSO/OIDC identity-connector page.
  A new connector-agent inventory page and backend endpoint are introduced. (The SSO/OIDC connector
  page is out of scope and remains where it is.)
- **The four resource items are nested** under the new Resources parent; the existing flat top-level
  entries for them are removed (the Trusted-clusters leaf view is handled per Requirement 5).
- **Relay join tokens become dynamic**: a backend-backed, expiring, single-use node-join-token store
  (mirroring the existing federation-token pattern) replaces reliance on the single static token for
  console-created relays.

A cross-cutting requirement also applies: every administrative operation that today is reachable from
**both** the CLI (`pathwardctl` → the auth service `/auth/v1`) and the web UI (the SPA → the webadmin
service `/admin/v1`) must share a single internal implementation, instead of the two services keeping
parallel handler logic. The new relay/token flows are built this way from the start, and the existing
duplicated operations are migrated onto shared cores. This is motivated by concrete drift already in
the tree: `random_token()` and the default-TTL constant are copy-pasted into both services, and
`create_lock` accepts a `ttl_secs` on the CLI side but not the web side — divergences that a unified
core eliminates.

## Requirements

### Requirement 1 — Resources sidebar group with summary

**User Story:** As a cluster administrator, I want a single "Resources" area in the sidebar that
summarizes my connected infrastructure, so that I can see the health of the cluster at a glance and
navigate to each resource type from one place.

#### Acceptance Criteria

1. WHEN an authenticated admin views the console sidebar THEN the system SHALL display a top-level
   "Resources" navigation item.
2. WHEN the admin clicks the "Resources" item THEN the system SHALL navigate to a Resources summary
   page that displays the current count of Relays, Connectors (agents), Pathways, and Remote Clusters
   connected to the current cluster.
3. WHEN the Resources item is present THEN the system SHALL render, as nested child items beneath it,
   exactly four links: "Relays", "Connectors", "Pathways", and "Remote Clusters".
4. WHEN the sidebar is rendered THEN the system SHALL NOT also show separate flat top-level entries
   for Relays, Connectors, Pathways, or Remote clusters (they exist only as Resources children).
5. WHEN a child item or the Resources summary page is the active route THEN the system SHALL show the
   Resources group in an expanded state with the active child visually indicated.
6. WHEN any summary count cannot be retrieved THEN the system SHALL display an error indicator for the
   affected count without blocking the rest of the page from rendering.
7. WHERE the summary counts are displayed THEN the system SHALL reflect live cluster state at page
   load (relays/connectors/remote-cluster tunnels from the live tunnel pool; pathways from the
   orchestrator), consistent with the counts shown on each child page.

### Requirement 2 — Resources child pages reuse existing table views

**User Story:** As an administrator, I want each Resources child to open the familiar table view of
all items of that type, so that I keep the existing detail without relearning the UI.

#### Acceptance Criteria

1. WHEN the admin clicks "Relays" THEN the system SHALL display the relays table (the existing
   `GET /admin/v1/relays` view) within the Resources area.
2. WHEN the admin clicks "Pathways" THEN the system SHALL display the pathways table (the existing
   `GET /admin/v1/pathways` view, including the existing terminate action).
3. WHEN the admin clicks "Remote Clusters" THEN the system SHALL display the remote-clusters table
   (the existing `GET /admin/v1/federation/remote_clusters` view, including mint-token and revoke).
4. WHEN the admin clicks "Connectors" THEN the system SHALL display a table of connector *agents*
   (bots) currently known to the cluster, sourced from a connector-agent inventory endpoint.
5. WHEN a child page loads its data and the request fails with 401 THEN the system SHALL route to the
   login page; IF it fails with 403 THEN the system SHALL show the insufficient-privileges screen
   (consistent with existing console behavior).

### Requirement 3 — Connector-agent inventory

**User Story:** As an administrator, I want to see the connector agents that have joined my cluster,
so that I can confirm my workload-identity bots are connected.

#### Acceptance Criteria

1. WHEN the admin opens the Connectors (agents) page THEN the system SHALL list each connector agent
   known to the cluster with at least its name, the roles it may impersonate, and a last-seen/last-join
   timestamp.
2. WHERE a connector agent has an active tunnel/identity THEN the system SHALL indicate its online
   state distinctly from agents that are known but not currently connected.
3. WHEN no connector agents are known THEN the system SHALL render an empty table state rather than an
   error.
4. WHEN the connector-agent list is requested THEN the system SHALL require admin authorization and
   SHALL NOT expose any secret material (no token values, no private keys).

### Requirement 4 — Add Relay creation flow

**User Story:** As an administrator, I want an "Add Relay" button that walks me through defining a new
relay and returns its config and a join token, so that I can bring a relay online without hand-editing
static server configuration.

#### Acceptance Criteria

1. WHEN the admin views the Relays page THEN the system SHALL display an "Add Relay" action.
2. WHEN the admin activates "Add Relay" THEN the system SHALL present a form capturing at minimum: the
   relay node name, the roles to grant the relay, the advertised app(s) (name + URI, optional
   TCP ports), and a **selectable join-token validity timeframe**.
3. WHEN the admin selects a token validity timeframe THEN the system SHALL offer a bounded set of
   choices (e.g. a short list of durations) and SHALL reject a custom value outside the allowed range.
4. IF the node name is empty, malformed, or already in use by an existing relay definition THEN the
   system SHALL reject the submission with a clear, field-level error and SHALL NOT create any token or
   record.
5. WHEN a valid form is submitted THEN the system SHALL persist the relay definition and all
   associated data required for the relay to connect successfully (node name, granted roles, advertised
   apps, and a node-join-token record bound to that relay), atomically enough that a partial failure
   leaves no half-created relay.
6. WHEN the relay definition is created THEN the system SHALL mint a node join token that (a) expires
   at the selected validity horizon, (b) is single-use, (c) carries the granted roles, and (d) is
   accepted by the join API so that a relay presenting it can actually join the cluster.
7. WHEN creation succeeds THEN the system SHALL return to the admin, in one result view: the plaintext
   join token shown exactly once, and a generated relay YAML config file whose schema matches the relay
   binary's config (`proxy_addr`, `proxy_sni`, `node_name`, `apps[]`), with the token deliberately
   **excluded** from the YAML and documented as supplied separately.
8. WHEN the result view is shown THEN the system SHALL provide copy-to-clipboard (and/or download) for
   both the token and the YAML, and SHALL state that the token will not be retrievable again.
9. WHEN a minted node join token reaches its expiry or is consumed THEN the system SHALL reject any
   further join attempt using that token.
10. WHEN the relay later connects using the token THEN the system SHALL show that relay in the relays
    table (live tunnel) and SHALL reconcile it with its stored definition.

### Requirement 5 — Remote Clusters creation flow (leaf join configuration)

**User Story:** As a root-cluster administrator, I want a creation flow on the Remote Clusters page
that produces everything a leaf cluster needs to join me, so that an operator of the leaf can join
without me assembling values by hand.

#### Acceptance Criteria

1. WHEN the admin views the Remote Clusters page on a root/default cluster THEN the system SHALL
   display a creation action (an enhancement of the existing "Mint join token") that captures the
   intended leaf cluster name, an optional role map, and a **selectable token validity timeframe**.
2. WHEN the admin submits the form THEN the system SHALL mint a single-use federation join token with
   the selected TTL via the existing federation token mechanism, refusing if the cluster lacks a
   persistent CA.
3. WHEN the token is minted THEN the system SHALL present a generated leaf configuration that assembles
   the full set of values the leaf needs — the local name for this root, the root proxy/auth address,
   the root tunnel address, the role map, and the token — and SHALL show the token exactly once.
4. WHEN the leaf configuration is presented THEN the system SHALL render it as copyable artifact(s)
   (e.g. a Helm `federation:` values snippet and/or a `pathwardctl federation join` invocation) and
   SHALL exclude the token from any persisted/ConfigMap-style output, marking it as a secret supplied
   separately.
5. WHERE the current cluster is a leaf (it trusts at least one root) THEN the system SHALL continue to
   show the Trusted-clusters view for that cluster rather than the root-side creation flow, preserving
   the existing leaf/root mutual-exclusivity behavior.
6. WHEN a leaf successfully joins using the minted token THEN the system SHALL list it on the Remote
   Clusters page with its online (tunnel) state, consistent with existing behavior.

### Requirement 6 — Pathways creation flow

**User Story:** As an administrator, I want to create a pathway from the console using the same guided
pattern as Add Relay, so that I can provision a pathway without using the CLI.

#### Acceptance Criteria

1. WHEN the admin views the Pathways page THEN the system SHALL display an "Add Pathway" action.
2. WHEN the admin activates "Add Pathway" THEN the system SHALL present a form capturing the pathway
   configuration required by the orchestrator (at minimum the backend selection, the pathway spec
   fields the chosen backend requires, and the role(s) authorized for the pathway).
3. WHEN the form offers a backend THEN the system SHALL default to the cluster's configured default
   backend and SHALL only allow backends the cluster supports.
4. IF required spec fields are missing or invalid for the selected backend THEN the system SHALL reject
   the submission with a clear error and SHALL NOT create a pathway.
5. WHEN a valid form is submitted THEN the system SHALL create the pathway via the admin-exposed
   create-pathway API (backed by the orchestrator's create flow) and SHALL store the pathway in the
   cluster.
6. WHEN pathway creation requires the in-VM agent tunnel before readiness THEN the system SHALL reflect
   the pathway's provisioning/ready state to the admin rather than reporting success prematurely, and
   SHALL surface a creation failure as a clear error.
7. WHEN creation succeeds THEN the system SHALL show the new pathway in the pathways table.

### Requirement 7 — Security, authorization, and secret handling

**User Story:** As a security-conscious operator, I want all new creation flows to be admin-gated and
to handle secrets safely, so that adding resources cannot become an escalation or leak vector.

#### Acceptance Criteria

1. WHEN any new admin endpoint (summary counts, connector-agent list, create relay, mint relay token,
   create pathway, enhanced remote-cluster create) is called THEN the system SHALL require admin
   authorization via the existing `require_admin` middleware.
2. WHEN any new mutating endpoint is called THEN the system SHALL enforce the existing CSRF
   double-submit protection.
3. WHEN any new mutating endpoint succeeds or fails THEN the system SHALL emit an audit event
   consistent with existing audit conventions (e.g. relay created, relay token minted, pathway created),
   recording the actor and target but never the secret value.
4. WHEN any token or key is generated THEN the system SHALL store it only as a hash (or not at all) and
   SHALL return the plaintext exactly once, never logging it and never including it in any persisted
   config artifact or ConfigMap-style output.
5. WHEN a generated YAML config file is produced THEN the system SHALL NOT include any secret (join
   token, encryption key, password) in that file, consistent with the project's "secrets never in
   config files/ConfigMaps" rule.
6. WHERE the relay token store or relay-definition records are persisted THEN the system SHALL use the
   cluster backend such that consumption/expiry survives a server restart.

### Requirement 8 — Code-quality and project constraints

**User Story:** As a maintainer, I want this feature to meet the project's standing engineering
constraints, so that it can be merged without regressions.

#### Acceptance Criteria

1. WHEN new non-test Rust code is added THEN the system SHALL contain no `unwrap`, `expect`, or
   `panic!` in non-test paths, and `scripts/check-no-panic.sh` SHALL remain clean.
2. WHEN the workspace is built THEN `cargo clippy --workspace --all-targets -- -D warnings` SHALL pass
   and `#![forbid(unsafe_code)]` SHALL remain in effect for affected crates.
3. WHEN new behavior is added THEN it SHALL be covered by tests written test-first (backend handlers
   and token/record logic with Rust unit/integration tests), and `cargo test --workspace` SHALL pass.
4. WHEN the SvelteKit UI changes THEN the embedded assets SHALL be rebuilt so the `rust-embed` build
   contract test (`embedded_assets_contain_index`) passes.
5. WHEN the chart/config surface is affected THEN the relevant DESIGN.md / README docs SHALL be
   updated, and no secret SHALL be introduced into any ConfigMap.

### Requirement 9 — Unified command core across CLI and web interfaces

**User Story:** As a maintainer, I want every operation that both the CLI and the web UI can perform to
run the same internal code, so that the two interfaces never drift in behavior, validation, or audit,
and a fix applies to both at once.

#### Acceptance Criteria

1. WHEN an administrative operation is exposed by both the auth service (`/auth/v1`, used by
   `pathwardctl`) and the webadmin service (`/admin/v1`, used by the SPA) THEN the system SHALL place
   the operation's business logic (validation, persistence, side effects, audit-event construction) in
   a single shared implementation that both service handlers call.
2. WHEN such an operation is unified THEN each service handler SHALL be reduced to a thin adapter that
   differs only in authentication/authorization (certificate vs. session+CSRF) and transport
   concerns, delegating the operation itself to the shared core.
3. WHEN the shared core performs an operation THEN it SHALL produce identical results, validation
   errors, and audit events regardless of which interface invoked it (e.g. the same duplicate-name
   rejection, the same TTL handling, the same audit event kind), with the acting admin recorded in
   every case.
4. WHEN the duplicated helpers and constants that currently exist in both services (at minimum the
   random-token generator and the federation token default-TTL constant) are addressed THEN they SHALL
   exist in exactly one location referenced by both services.
5. WHEN an operation currently behaves differently across the two interfaces (e.g. lock creation
   accepting a TTL on the CLI but not the web) THEN unification SHALL converge them on the same
   behavior, and the converged behavior SHALL be available from both interfaces.
6. WHEN a new operation is added that is intended to be available from both interfaces THEN it SHALL
   follow this shared-core pattern from the outset (as the relay/token flows in Requirements 4–6 do).
7. WHEN operations are unified THEN existing externally-observable behavior (HTTP status codes,
   response shapes consumed by the SPA, CLI output) SHALL be preserved unless a deliberate convergence
   is called out, and SHALL be guarded by tests asserting parity between the two interfaces.
8. WHERE an operation is intentionally exposed by only one interface (e.g. CA rotation via the CLI,
   browser session/login bootstrap via the web) THEN it SHALL remain single-interface and is NOT
   required to be moved into the shared core, though it MAY reuse shared helpers.

## Assumptions

- The relevant DESIGN docs to update include `services/webadmin/DESIGN.md`,
  `bins/pathward-server/DESIGN.md`, `crates/join/DESIGN.md` (if present), and `ARCHITECTURE.md`.
- "Connected to the current cluster" for counts means: relays = live tunnel pool entries of cluster
  kind; connectors = known connector-agent records (with online derived from identity/tunnel);
  pathways = orchestrator-listed pathways; remote clusters = `list_remote()` length.
- Selectable token validity is presented as a bounded duration picker (e.g. 1h / 12h / 24h / 7d), not
  an arbitrary free-form input, to keep tokens short-lived by default.
- The existing SSO/OIDC connector page and the Hosts page remain available (their placement outside
  the Resources group is unchanged unless a later phase moves them).

## Out of scope

- Editing or deleting relay definitions after creation (beyond what the live tunnel pool already
  reflects), unless added in a later phase.
- Reworking the SSO/OIDC identity-connector page.
- Cross-cluster RBAC correctness for non-app resources (a known federation follow-up).
- The end-user client `pathward` (not an admin tool) is unchanged. `pathwardctl` is in scope: it
  gains the relay subcommand and is the CLI half of the unified cores (Requirement 9).
- Single-interface operations (CA rotation, certificate issuance, browser session/login bootstrap,
  SCIM provisioning protocol endpoints) are not required to move into the shared core (Requirement
  9.8); only operations genuinely exposed by both interfaces are unified.
- Making relay/pathway state durable beyond the existing backend semantics (the dev in-memory backend
  remains ephemeral; durability follows whatever backend is configured).
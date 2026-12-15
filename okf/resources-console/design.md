---
type: "API Reference"
title: "Design Document"
description: "This feature reorganizes the pathwarden admin console around a single Resources area and adds guided creation flows for Relays, Pathways, and Remote Clusters, plus a new connectora"
resource: "resources-console/design.md"
tags:
  - "resources"
  - "console"
  - "design"
  - "document"
  - "overview"
  - "architecture"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document

> [!summary]
> Introducing a nested group touches shared layout used by every page; mitigation is keeping child hrefs pointed at existing routes (minimal blast radius) and verifying active-state highlighting for...

## Overview

This feature reorganizes the pathwarden admin console around a single **Resources** area and adds
guided creation flows for Relays, Pathways, and Remote Clusters, plus a new connector-agent
inventory. The console is a SvelteKit SPA (`services/webadmin/ui/`) embedded into `pathward-server`
via `rust-embed`, talking to the `/admin/v1/*` API (`services/webadmin/`), which is backed by a single
`AdminState` and gated by `require_admin` (session + `admin` role + CSRF).

The largest piece of new backend engineering is a **dynamic node-join-token store**: today relay
joins validate against a fixed list of configured tokens (`crates/join::TokenValidator`), so there is
no way to mint a per-relay token with a chosen expiry. We add a backend-keyed token store (mirroring
the existing `pw_federation::FederationTokens` pattern) and teach `TokenValidator` to consult it, so
an admin-minted token actually lets a relay join. We also persist a small **relay-definition record**
so a created relay is stored in the cluster and its YAML can be regenerated, and reconciled with the
live tunnel pool once it connects.

The remaining flows reuse existing machinery: pathway creation calls the orchestrator's existing
`create`; the remote-cluster flow enhances the existing `federation_mint_token` to also return the
non-secret connection parameters a leaf needs, so the UI can assemble a complete join config.

**Unified core, two front doors (web + CLI).** Every minting/creation flow here is exposed through
*both* the web console (`/admin/v1`, session + CSRF) and the auth service (`/auth/v1`, cert-authed),
with the actual logic living in a shared crate that both call — never duplicated. This mirrors the
existing federation precedent exactly: `pathwardctl federation token` → `POST /auth/v1/federation/
tokens` and the SPA → `POST /admin/v1/federation/tokens` both call `pw_federation::FederationTokens::
mint`. We apply the same shape to relay/node-token creation: a shared `relayprov` core called by an
auth-service endpoint (the CLI's door) and the webadmin endpoint (the SPA's door), with a new
`pathwardctl relay` subcommand as the CLI surface. So there is one internal code path and two ways to
drive it.

This is not limited to the new flows: per Requirement 9, **all** operations currently reachable from
both interfaces are unified onto shared cores (`crates/adminops`), and the duplicated handler logic
and copy-pasted helpers in the two services are removed. See *Unified command cores (CLI + web)* for
the convention and the full inventory.

## Architecture

```mermaid
flowchart TB
  subgraph UI["SvelteKit console (/web)"]
    NAV["Sidebar: Resources group<br/>(summary + 4 children)"]
    SUM["Resources summary page"]
    RLY["Relays page + Add Relay"]
    CON["Connectors (agents) page"]
    PW["Pathways page + Add Pathway"]
    RC["Remote Clusters page + Create leaf config"]
  end

  subgraph API["/admin/v1 (require_admin + CSRF)"]
    SUMEP["GET /resources/summary"]
    CAEP["GET /connector_agents"]
    CRLY["POST /relays  →  {token, yaml}"]
    CPW["POST /pathways"]
    FEDT["POST /federation/tokens (enhanced)"]
  end

  subgraph BE["Backend / shared state"]
    NTS["NodeTokenStore<br/>/node_join_tokens/&lt;hash&gt;"]
    RDEF["Relay defs<br/>/relay_defs/&lt;name&gt;"]
    BOTS["Bot records<br/>/bots/&lt;name&gt;"]
    POOL["RelayPool (live tunnels)"]
    ORCH["Pathways Orchestrator"]
    TRUST["federation TrustStore + FederationTokens"]
    VAL["TokenValidator (static + dynamic)"]
  end

  NAV --> SUM & RLY & CON & PW & RC
  SUM --> SUMEP
  CON --> CAEP
  RLY --> CRLY
  PW --> CPW
  RC --> FEDT
  SUMEP --> POOL & BOTS & ORCH & TRUST
  CAEP --> BOTS & POOL
  CRLY --> RDEF & NTS
  CPW --> ORCH
  FEDT --> TRUST
  NTS -. consulted at join .-> VAL
```

```mermaid
sequenceDiagram
  participant A as Admin (browser)
  participant W as /admin/v1/relays (POST)
  participant B as Backend
  participant R as New relay (later)
  participant J as auth /join + TokenValidator

  A->>W: {node_name, roles, apps, ttl_secs}
  W->>B: ensure /relay_defs/<name> absent
  W->>B: create /relay_defs/<name> (def)
  W->>B: NodeTokenStore.mint(secret, {roles, node_name, ttl})
  W-->>A: {token (once), yaml}
  Note over A,R: operator installs relay with yaml + token
  R->>J: POST /auth/v1/join {token, node_name}
  J->>B: NodeTokenStore.consume(token) → record (expiry/name/single-use)
  J-->>R: cert/key/ca (roles from record)
  R->>B: opens reverse tunnel → RelayPool, heartbeats apps
  A->>W: GET /relays shows it live (reconciled with def)
```

### Why these choices

- **Mirror `FederationTokens`, don't reuse it.** Federation tokens are `TokenKind::TrustedCluster`
  and carry no role payload (trust is established by the handshake). Node tokens must carry
  `roles`/`impersonate_roles`/`allowed_node_names`/`kind=Node`, so they need their own record type and
  keyspace. The store mechanics (hash-as-key, single-use via atomic create/delete, TTL on consume,
  survives restart) are identical in spirit.
- **Hash-keyed dynamic tokens, not bcrypt-over-all.** The static `TokenValidator` runs bcrypt against
  every configured token for constant-time matching of the *shared* token. Dynamic per-relay tokens
  are looked up by `sha256(secret)` as the backend key (O(1)), exactly like `FederationTokens`. The
  plaintext is never stored.
- **Nav nesting is a presentation change.** Child links can point at existing routes, so we avoid
  moving most page files. Only two new routes are added (summary + connector-agents).
- **Reuse the orchestrator's `create`.** It already enforces RBAC, quotas, capability validation, and
  identity injection. The admin endpoint synthesizes a `CertIdentity` from the admin caller and calls
  it; no new pathway lifecycle logic.

## Unified command cores (CLI + web)

Per Requirement 9, every operation reachable from both the auth service (`/auth/v1`, the
`pathwardctl` door) and the webadmin service (`/admin/v1`, the SPA door) gets a single shared
implementation; the two handlers become thin adapters. `relayprov` (below) is one instance of this
convention; this section defines the convention and the migration of the existing duplicated
operations.

**Mechanism.** A shared crate **`crates/adminops`** (no service dependencies; depends only on the
domain stores/traits — `pw-rbac`, `pw-locks`, `pw-audit`, `pw-federation`, `pw-pathways-svc`,
`pw-backend`, `pw-errs`) exposes one function per operation. Each takes the domain handles it needs
plus the **actor** (acting admin username) and the request, performs validation + mutation + side
effects, **emits the audit event itself** (so the event kind and fields are identical from either
door), and returns the domain result:

```rust
// crates/adminops/src/lib.rs (illustrative)
pub mod roles {            // create / list / delete  → over Arc<dyn RoleStore> + Arc<dyn Log>
    pub async fn create(roles: &Arc<dyn RoleStore>, audit: &Arc<dyn Log>, actor: &str,
                        role: pw_rbac::Role) -> Result<pw_rbac::StoredRole>;
    // ...
}
pub mod locks {            // create (with ttl_secs) / delete / list
pub mod audit_ops {        // search(kind, limit)
pub mod federation {       // mint_token (enriched), list_remote/list_trusted, delete_remote/delete_trusted
pub mod pathways_ops {     // list / get / create / terminate (wrapping the Orchestrator)
pub fn random_token() -> Result<String>;   // the one copy, replacing both services' duplicates
```

The **handlers stay per-service** and keep what is genuinely interface-specific:
- **authn/authz** — auth verifies the admin certificate (`require_admin(headers)`); webadmin relies on
  the session middleware + CSRF and the `Caller` extension.
- **presentation projection** — interface-specific DTOs stay in the adapter. The core returns domain
  types (e.g. `StoredRole`, `RemoteCluster`); webadmin maps to `RoleDto { origin, editable }` and
  computes `RemoteClusterDto.online` from its `RelayPool` (which the auth service does not have). The
  *operation* (the mutation + validation + audit) is shared; the *view* is not.

**Inventory and target cores**

| Operation | Current duplication | Shared core | Convergence |
|---|---|---|---|
| Federation mint token | `random_token` + `DEFAULT_FED_TOKEN_TTL_SECS` copied in both; near-identical bodies | `adminops::federation::mint_token` | both return the **enriched** `{token, cluster_name, root_addr, tunnel_addr}` |
| Federation list/delete (remote, trusted) | both call `TrustStore` with their own shaping | `adminops::federation::{list_*,delete_*}` | core returns domain records; `online` projection stays in webadmin |
| Roles create/list/delete | dup-name check + `roles.put` + `role.created/deleted` audit in both | `adminops::roles::*` | identical validation + audit; webadmin keeps `RoleDto` projection |
| Locks create/delete/list | duplicated; **web lacks `ttl_secs`** | `adminops::locks::*` | converge on TTL support from both doors |
| Audit search | duplicated default-100 + `audit.search` | `adminops::audit_ops::search` | identical default/limit handling |
| Pathways list/get/create/terminate | both wrap the Orchestrator with different DTOs | `adminops::pathways_ops::*` | create exposed from both doors (web gains it); shared status mapping |
| Relay provisioning + token | new | `relayprov::provision_relay` (§2) | built unified from the start |
| `random_token()` | identical fn in both `handlers.rs` | `adminops::random_token` | single definition |

**SCIM note.** The auth `/scim/v2/*` endpoints are the *inbound SCIM provisioning protocol*
(IdP-driven, SCIM-shaped payloads); the webadmin user/group endpoints are *admin-driven CRUD* over the
same `/scim_users/`+`/usergroups/` keyspace. They are not the same operation, so they are **not**
merged; instead the shared keyspace read/write helpers (`list_typed`/`put_json`/`ensure_absent`,
currently in webadmin) move into `adminops` so both layers share the storage primitives while the
SCIM-protocol parsing stays in auth (Requirement 9.8 — different operations may share helpers without
merging).

**Audit actor consistency.** Today auth tags the actor as a custom `admin` field while webadmin uses
`actor`; the shared cores standardize on `actor` (with the acting username) so audit records are
uniform across interfaces (Requirement 9.3).

This migration is behavior-preserving except for the deliberate convergences noted (web lock TTL, web
pathway-create, enriched federation response, unified audit actor field); it is guarded by parity
tests (Testing Strategy) and sequenced after the new relay/connector work so the convention is proven
on the new code first.

## Components and Interfaces

### 1. `crates/join` — dynamic node-join-token store (NEW)

New `NodeTokenStore` over `Arc<dyn Backend>`, keyspace `"/node_join_tokens/"`. The record mirrors the
metadata fields of `AllowedToken` (minus the bcrypt hash, since the key *is* the hash):

```rust
const NODE_TOKEN_PREFIX: &str = "/node_join_tokens/";

#[derive(Serialize, Deserialize, Clone)]
pub struct NodeTokenRecord {
    pub roles: Vec<String>,
    pub impersonate_roles: Vec<String>,
    pub allowed_node_names: Vec<String>,
    pub allowed_bot_names: Vec<String>,
    pub kind: TokenKind,            // serialize as "node"/"trusted_cluster"
    pub expires_at_unix: Option<u64>,
}

pub struct NodeTokenStore { backend: Arc<dyn Backend> }
impl NodeTokenStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self;
    /// Persist a single-use token keyed by sha256(secret); fails if it already exists.
    pub async fn mint(&self, secret: &str, record: NodeTokenRecord) -> Result<()>;
    /// Look up + consume (single-use): fetch by hash, reject if expired, then delete.
    /// Returns the record's grant on success; NotFound/expired → AccessDenied.
    pub async fn consume(&self, secret: &str) -> Result<NodeTokenRecord>;
}
```

`TokenValidator` gains an **optional** dynamic store; validation tries the static list first (existing
behavior, unchanged), then the dynamic store:

```rust
pub struct TokenValidator { tokens: Vec<AllowedToken>, backend: Arc<dyn Backend>, dynamic: bool }
impl TokenValidator {
    pub fn new(tokens, backend) -> Self;          // dynamic = false (unchanged default)
    pub fn with_dynamic(mut self, on: bool) -> Self;
}
// validate(): if no static match, and dynamic enabled, hash ctx.token → NodeTokenStore.consume().
//   On success enforce expiry + node/bot-name allowlists (same rules) and return Granted.
//   consume() already deletes single-use atomically (no /join_tokens/used marker needed).
```

This keeps the static path byte-for-byte identical (no behavioral change to existing joins) and adds
the dynamic path only when explicitly enabled by the server wiring.

### 2. `crates/relayprov` — shared relay-provisioning core (NEW)

The single source of truth for "create a relay" so the web and CLI front doors run identical logic.
A small crate depending on `pw-join`, `pw-backend`, `pw-errs`, `serde`, `serde_yaml` (no service
deps, so both `services/auth` and `services/webadmin` can use it). It owns the relay-def record, the
YAML generator, and the orchestration that validates input → mints a node token → persists the def:

```rust
const RELAY_DEF_PREFIX: &str = "/relay_defs/";

#[derive(Serialize, Deserialize, Clone)]
pub struct AppEntryDto { pub name: String, pub uri: String, #[serde(default)] pub tcp_ports: Vec<u16> }

#[derive(Serialize, Deserialize, Clone)]
pub struct RelayDef {
    pub node_name: String,
    pub roles: Vec<String>,
    pub apps: Vec<AppEntryDto>,
    pub created_at_unix: u64,
}

/// Non-secret proxy coordinates baked into the generated YAML.
pub struct ProxyParams { pub proxy_addr: String, pub proxy_sni: String }

pub struct ProvisionRelayReq {
    pub node_name: String,
    pub roles: Vec<String>,
    pub apps: Vec<AppEntryDto>,
    pub ttl_secs: u64,            // 0 → default; clamped to [MIN_TTL, MAX_TTL]
}
pub struct ProvisionRelayOut { pub token: String, pub yaml: String }   // token shown once

/// Validate inputs, mint a single-use node token (roles + node-name bound + TTL), persist the
/// RelayDef, and render the YAML. Token is minted BEFORE the def create so a def-create race leaves
/// only a self-expiring orphan token, never a half-created relay (see Error Handling).
pub async fn provision_relay(
    backend: Arc<dyn Backend>,
    req: ProvisionRelayReq,
    proxy: &ProxyParams,
) -> Result<ProvisionRelayOut>;

/// Pure, separately testable: render a `RelayConfig`-shaped YAML (no secret). Field names/serde match
/// the `bins/relay` schema; round-trips through its deserializer in tests.
pub fn render_relay_yaml(def: &RelayDef, proxy: &ProxyParams) -> Result<String>;

pub const MIN_TTL: u64 = 300;
pub const MAX_TTL: u64 = 7 * 24 * 3600;
```

Both service handlers become thin: authn/authz + audit tagging + call `relayprov::provision_relay`.
The relay-def list (for reconcile) is a simple range read both can share.

### 3. `services/webadmin` + `services/auth` — endpoints (two doors, one core)

Mirroring the federation precedent, every new flow is reachable from the SPA (`/admin/v1`,
session + CSRF) and the CLI (`/auth/v1`, cert-authed admin). Both handlers call the shared core.

Web console routes (`services/webadmin/src/lib.rs::router`, behind `require_admin`):

| Method/Path | Handler | Core it calls |
|---|---|---|
| `GET /admin/v1/resources/summary` | `resources_summary` | pool/bots/orch/trust counts |
| `GET /admin/v1/connector_agents` | `connector_agents` | `/bots/` range read |
| `POST /admin/v1/relays` | `create_relay` | `relayprov::provision_relay` |
| `GET /admin/v1/relays/defs` | `list_relay_defs` *(optional)* | relay-def range read |
| `POST /admin/v1/pathways` | `create_pathway` | `orch.create` |
| `POST /admin/v1/federation/tokens` | `federation_mint_token` (enhanced) | `pw_federation` + leaf params |

Auth service routes (`services/auth/src/lib.rs::router`, cert-authed admin — the CLI's door):

| Method/Path | Handler | Core it calls |
|---|---|---|
| `POST /auth/v1/relays` | `provision_relay` | `relayprov::provision_relay` (returns `{token, yaml}`) |
| `GET /auth/v1/relays/defs` | `list_relay_defs` *(optional)* | relay-def range read |
| `POST /auth/v1/federation/tokens` *(existing, enhanced)* | `federation_mint_token` | `pw_federation` + leaf params |

`/auth/v1/pathways` already exists for create; the CLI can grow a `pathway create` later (optional
symmetry, not required here). Relay/connector/remote-cluster *lists* are already on the auth side
(`/auth/v1/resources/...`, `/auth/v1/federation/...`).

DTOs:

```rust
#[derive(Serialize)]
struct ResourceSummary { relays: usize, connectors: usize, pathways: usize, remote_clusters: usize }

#[derive(Serialize)]
struct ConnectorAgentDto {
    name: String,
    impersonate_roles: Vec<String>,   // BotRecord.permitted_roles
    last_join_unix: u64,
    online: bool,                     // best-effort; see Error Handling / limitations
}

#[derive(Deserialize)]
struct CreateRelayReq {
    node_name: String,
    #[serde(default)] roles: Vec<String>,
    apps: Vec<AppEntryDto>,
    #[serde(default)] ttl_secs: u64,  // 0 → default; clamped to allowed range
}
#[derive(Serialize)]
struct CreateRelayResp { token: String, yaml: String }  // token shown once; yaml has NO token
```

- **`resources_summary`** — `relays` = `state.relays.list()` count of `ClusterNode` kind; `connectors`
  = number of bot records under `/bots/`; `pathways` = `orch.list_all().len()` (0 if disabled);
  `remote_clusters` = `trust_store.list_remote().len()`. Each count is computed independently so the UI
  can show a per-card error (Requirement 1.6) — the handler returns all four; a future refinement may
  split into per-count endpoints, but a single object with best-effort fields is sufficient and the UI
  renders an error badge if the whole request fails.
- **`connector_agents`** — range-read `/bots/` records (`BotRecord { name, permitted_roles,
  last_join_time }`) into `ConnectorAgentDto`. `online` is best-effort (see limitations).
- **`create_relay` (webadmin) / `provision_relay` (auth)** — both are thin wrappers: authn/authz
  (session+CSRF vs cert), then `relayprov::provision_relay(backend, req, proxy)`, then audit
  (`relay.created` + `relay.token_minted` tagged with the caller). The shared core does the real work
  (validate name `[A-Za-z0-9_-]` + apps, clamp TTL, `ensure_absent("/relay_defs/<name>")`, mint the
  node token, persist the def, render YAML). Identical `{token, yaml}` result from either door.
- **`create_pathway`** — synthesize a `CertIdentity` from the admin `Caller` (username + roles), build
  a `CreateReq { spec, roles }` from `CreatePathwayReq` (defaults applied per backend), call
  `orch.create(&owner, req)`, return the resulting `PathwayDto`. `orch.create` blocks until `Ready`
  or fails closed within `readiness_timeout`; the handler surfaces the final status (Requirement 6.6).
- **`federation_mint_token` (enhanced, both doors)** — the enrichment is applied to **both** the
  webadmin and the auth handlers (which already share `pw_federation`), so `pathwardctl federation
  token` and the SPA get the same richer response. Minting is unchanged; the response gains non-secret
  leaf params so either client can assemble a complete config:

```rust
#[derive(Serialize)]
struct FederationTokenDto {
    token: String,            // once
    cluster_name: String,     // this root's name (state.cluster) → leaf's federation.name target
    root_addr: String,        // proxy public addr (host:port)
    tunnel_addr: String,      // tunnel addr (usually = root_addr)
}
```

### 4. State additions (`services/webadmin` + `services/auth`)

The generated YAML needs the proxy's public address + SNI, so both service states carry them
(populated in `pathward-server` from `pw_config::Root` proxy section — `proxy.public_addr` / the
server name used in `_helpers.tpl`). `AdminState` gains `proxy_public_addr` / `proxy_sni`; the auth
`AppState` already has the proxy coordinates it injects into pathways (`proxy_addr`/`proxy_sni`), so
its `provision_relay` handler reuses those. The relay YAML itself is rendered by
`relayprov::render_relay_yaml` (§2) — `RelayConfig`-shaped, field names matching `bins/relay`, with a
comment header noting the join token is supplied separately (`--token` / `PATHWARD_JOIN_TOKEN`) and
never embedded (Requirement 7.5). `AdminState.persistent_ca` continues to gate federation minting.

### 5. `bins/pathward-server` wiring

- Enable the dynamic token path on the validator the auth `join` handler uses:
  `TokenValidator::new(static_tokens, backend).with_dynamic(true)`. Same backend, so no new plumbing —
  this is what makes a relay-minted token (from either door) actually accepted at join.
- Populate `AdminState.proxy_public_addr` / `proxy_sni` from config when assembling `AdminState`, and
  ensure the auth `AppState` exposes the same coordinates for `provision_relay`.

### 6. `bins/pathwardctl` — CLI surface (the auth-service door)

A new `relay` subcommand mirroring the `federation` one (cert-authed admin against `/auth/v1`):

```text
pathwardctl relay create --node-name r1 --role node,app,proxy \
    --app echo=tcp://127.0.0.1:9000 [--app web=http://127.0.0.1:8080] \
    --ttl-secs 3600
    → POST /auth/v1/relays {node_name, roles, apps, ttl_secs}
    → prints the YAML and the one-time token (token clearly marked, never logged elsewhere)
pathwardctl relay ls          → GET /auth/v1/relays/defs        (optional)
```

`--app name=uri` parsing mirrors the existing `--map`/`--allow` parsers (a small `parse_app` with a
unit test). The CLI is a thin HTTP client over the *same* auth endpoint the design adds for relay
provisioning, so it shares the `relayprov` core with the web console — one code path, two interfaces.
The existing `pathwardctl federation token` automatically benefits from the enriched response (§3),
printing the full leaf params alongside the token.

### 7. Frontend (`services/webadmin/ui/`)

**Nav (`src/routes/admin/+layout.svelte`).** Replace the flat Relays/Connectors/Pathways/Remote-or-
Trusted entries with a nested group. Introduce a light group type and render the parent plus indented
children, expanding when the group/route is active:

```ts
const nav = $derived([
  { href: '', label: 'Dashboard' },
  { label: 'Resources', href: '/resources', children: [
      { href: '/relays', label: 'Relays' },
      { href: '/connector-agents', label: 'Connectors' },
      { href: '/pathways', label: 'Pathways' },
      isLeaf ? { href: '/trusted-clusters', label: 'Trusted clusters' }
             : { href: '/remote-clusters', label: 'Remote clusters' },
  ]},
  { href: '/hosts', label: 'Host agents' },
  { href: '/connectors', label: 'SSO connectors' },   // existing page, renamed, kept reachable
  { href: '/roles', label: 'Roles' },
  { href: '/webusers', label: 'Web users' },
  { href: '/users', label: 'Users / groups' },
  { href: '/config', label: 'Configuration' },
  { href: '/audit', label: 'Audit log' },
  { href: '/locks', label: 'Locks' },
]);
```

The `navLinks` snippet renders children indented; a group is "expanded" when the summary route or any
child route is active (Requirement 1.5). The leaf/root mutual-exclusivity (Requirement 5.5) is
preserved by swapping the 4th child only.

**New routes / pages**
- `src/routes/admin/resources/+page.svelte` — summary cards (Relays / Connectors / Pathways / Remote
  Clusters) from `GET /resources/summary`; each card links to its child page; a failed load shows an
  error state without blocking siblings.
- `src/routes/admin/connector-agents/+page.svelte` — `DataTable` over `GET /connector_agents`
  (columns: name, impersonate roles, last seen, online badge). Modeled on `relays/+page.svelte`.

**Enhanced existing pages** (mirror the `webusers` create-dialog + `remote-clusters` token-dialog
patterns)
- `relays/+page.svelte` — add an **Add Relay** button → form dialog (node name, roles CSV, apps
  repeater of name/uri/tcp_ports, **token-validity `Select`** with bounded options) → `POST /relays`
  → result dialog showing the token (once, copy) and the YAML (`<pre>`, copy + download), with a
  "won't be shown again" warning.
- `pathways/+page.svelte` — add an **Add Pathway** button → form dialog (backend select defaulting to
  the cluster default, core spec fields with sensible defaults, roles CSV) → `POST /pathways` →
  toast + reload; surfaces provisioning/failure status from the response.
- `remote-clusters/+page.svelte` — extend the mint flow into a small form (leaf name, optional role
  map, **token-validity `Select`**) → `POST /federation/tokens` → result dialog assembling the full
  leaf config as copyable artifacts: a Helm `federation:` values snippet and a `pathwardctl federation
  join` invocation, built from the returned `cluster_name`/`root_addr`/`tunnel_addr` + the token
  (token marked secret, excluded from any persisted snippet).

**Types (`src/lib/api/types.ts`)** — add `ResourceSummary`, `ConnectorAgent`, `CreateRelayResp`, and
extend `FederationToken` with `cluster_name`/`root_addr`/`tunnel_addr`.

## Data Models

| Record | Key | Fields | Lifecycle |
|---|---|---|---|
| `NodeTokenRecord` | `/node_join_tokens/<sha256(secret)>` | roles, impersonate_roles, allowed_node_names, allowed_bot_names, kind, expires_at_unix | created by `create_relay`; deleted on first `consume` (single-use); expired tokens denied |
| `RelayDef` | `/relay_defs/<node_name>` | node_name, roles, apps[], created_at_unix | created by `create_relay`; read for reconcile/regenerate |
| `BotRecord` *(existing)* | `/bots/<name>` | name, permitted_roles, last_join_time | read by `connector_agents` |
| `RemoteCluster` *(existing)* | `/remote_clusters/<leaf>` | name, leaf_host_ca_pems, enabled, created_at | listed for summary + page |

Token-validity options (bounded; Requirement 4.3 / 5.1): **1 hour, 12 hours, 24 hours, 7 days**.
Server clamps `ttl_secs` to `[300, 7*24*3600]`; `0` → default (1 hour). A value outside the range is
rejected (`bad_parameter`).

## Error Handling

- All new endpoints return `AdminError` (existing wrapper) → JSON `{error}` with proper status; the UI
  surfaces field-level errors in dialogs (`cErr` pattern) and toasts for row actions.
- **Duplicate relay** — `ensure_absent` on `/relay_defs/<name>` → `409 AlreadyExists`; no token minted.
- **Invalid input** — empty/malformed node name or app, out-of-range TTL → `400 bad_parameter`.
- **Federation gating** — `federation_mint_token` keeps the `persistent_ca` guard (`400` when dev/no
  stable key).
- **Pathways disabled** — `create_pathway` returns `404 not_found` when `state.pathways` is `None`
  (matches existing pathway handlers).
- **Pathway create failure** — orchestrator emits `PATHWAY_DENIED`/fails closed; handler returns the
  error; UI shows it. A `Ready`-but-slow create is bounded by `readiness_timeout`.
- **Summary partial failure** — counts are computed best-effort; a total failure shows an error state
  on the summary page (Requirement 1.6).

**Known limitation — connector-agent online state.** Connector agents (bots) join once and then renew
certs; they do **not** register a named reverse tunnel in `RelayPool` the way relays/leaves do, so
there is no authoritative live-tunnel signal for a bot. `ConnectorAgentDto.online` is therefore a
best-effort heuristic derived from `last_join_time` freshness (e.g. within a renew window), and the
page surfaces **last seen** as the primary truth. This is documented in the design and the page copy
rather than presented as a hard liveness guarantee (honest-signal principle). Making bot liveness
authoritative is out of scope.

## Testing Strategy

TDD, per the project's per-crate cadence. No `unwrap`/`expect`/`panic` in non-test code;
`scripts/check-no-panic.sh` and `cargo clippy --workspace --all-targets -- -D warnings` clean.

**`crates/join` (unit, test-first)**
- `NodeTokenStore`: mint then consume returns the record; second consume → denied (single-use);
  expired record → denied; consumed marker survives a fresh store over the same backend (restart);
  hash-keying never stores plaintext.
- `TokenValidator` dynamic path: with `with_dynamic(true)`, a minted dynamic token validates and
  yields its roles; node-name allowlist enforced; static behavior unchanged when `dynamic=false`
  (existing tests must still pass).

**`crates/relayprov` (shared core, test-first — the single source of truth both doors use)**
- `provision_relay`: persists `/relay_defs/<name>`, mints a token, returns YAML containing the node
  name + apps and **no token**; duplicate name → `AlreadyExists`; bad TTL clamped/rejected; bad app →
  `bad_parameter`.
- Minted token is accepted by a `TokenValidator::with_dynamic(true)` over the same backend (integration
  across `relayprov` → `crates/join`) and grants the requested roles to the given node name.
- `render_relay_yaml`: pure unit test round-tripping through the relay `RelayConfig` deserializer
  (generated YAML parses back via `bins/relay`'s `serde_yaml`), proving schema fidelity + no token.

**`services/webadmin` + `services/auth` (handler unit tests over mock state + `MemoryBackend`)**
- `create_relay` (webadmin) and `provision_relay` (auth) both delegate to the core and return identical
  `{token, yaml}` for the same input (asserts the two doors stay unified).
- `resources_summary`: correct counts from seeded relays/bots/pathways/remotes.
- `connector_agents`: maps seeded `/bots/` records; empty → `[]` not error.
- `federation_mint_token` (both doors): response includes `cluster_name`/`root_addr`/`tunnel_addr`;
  still gated on `persistent_ca`.
- `create_pathway`: builds a spec with backend default + injects admin owner; pathways-disabled → 404.

**`crates/adminops` (unified cores, test-first)** — each operation tested once at the core over a
`MemoryBackend` + in-memory stores: roles create dup→`AlreadyExists`/list/delete; locks create with
and without `ttl_secs`/delete/list; audit search default-100; federation `mint_token` (persistent-CA
gate + enriched fields) and list/delete; pathways wrappers; `random_token` length/hex. Because the
logic lives here, the two service handlers don't each re-test it.

**Parity tests (Requirement 9.7)** — for a representative unified operation (e.g. role create and lock
create), a test drives the auth handler and the webadmin handler against the same backend and asserts
the same persisted record + same audit event kind/fields (actor aside), proving the two doors stay in
lockstep. Existing webadmin/auth handler tests are kept (now exercising the thin adapters) to lock the
externally-observable HTTP contracts (status codes, SPA response shapes).

**`bins/pathwardctl`** — `parse_app` (`name=uri`) unit test mirroring `parse_role_map`/
`parse_allow_rules` (valid, missing `=`, empty name/uri rejected). The HTTP path reuses the existing
tested `send` helper.

**Frontend** — rebuild `ui/build` so the `embedded_assets_contain_index` contract test passes; type
check (`npm run check`). Component behavior verified manually against the running console (the project
has no JS test runner wired); the new pages reuse audited `DataTable`/`Dialog` patterns.

**End-to-end (optional, manual)** — bring up the kind chart; from the console Add a Relay, then start
a relay with the generated YAML + token and confirm it appears in the Relays table and registers a
tunnel; mint a leaf config and confirm a leaf can join with it.

## Risks / flags

- **Cross-crate token contract.** The dynamic-token grant must produce exactly what the auth `join`
  handler expects (roles, impersonate, kind). Mitigation: a cross-crate test that mints via webadmin
  and validates via `crates/join`, plus keeping `kind: Node` explicit so a node token can never be
  used for a trusted-cluster join (and vice-versa).
- **Blocking pathway create.** `orch.create` blocks until ready; a slow/failing backend ties up the
  request until `readiness_timeout`. Acceptable for the mock/default backend; flagged for real VM
  backends (a future async/poll variant may be warranted, out of scope here).
- **Connector liveness** is best-effort (above) — a maintenance/clarity risk if mistaken for a hard
  signal; mitigated by surfacing "last seen" and explicit page copy.
- **Nav refactor regression.** Introducing a nested group touches shared layout used by every page;
  mitigation is keeping child hrefs pointed at existing routes (minimal blast radius) and verifying
  active-state highlighting for both desktop and mobile (`Sheet`) renders.
- **Secret discipline.** Tokens are returned once, stored only as a hash (or not at all), never
  logged, never written into the generated YAML or any ConfigMap (Requirement 7.4–7.5).
- **Unification refactor blast radius.** Migrating the existing duplicated operations (roles, locks,
  audit, federation, pathways) into `crates/adminops` touches handlers in both services at once — a
  regression risk if a response shape the SPA depends on changes. Mitigations: the core handles only
  the operation (mutation/validation/audit) while interface-specific DTO projection stays in each
  adapter; behavior is behavior-preserving except the explicitly-listed convergences; parity tests +
  the retained per-service handler tests guard the HTTP contracts. The migration is sequenced **after**
  the new relay/connector flows (which establish the pattern), so it can be done incrementally,
  one operation at a time, with the suite green between each.
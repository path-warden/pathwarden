---
schema_version: 1
id: OKF-M462PFB28VT3
type: design
---

# Design Document

## Context

The pathwarden admin console (SvelteKit SPA at `services/webadmin/ui/`, embedded into `pathward-server`
via `rust-embed`, talking to `/admin/v1/*` gated by `require_admin`) today exposes flat, read-mostly
sidebar pages for Relays, Connectors (SSO/OIDC), Pathways, Remote clusters, and Trusted clusters, with
no way to **provision** new infrastructure: relay join tokens are static (one shared
`PATHWARD_JOIN_TOKEN`), there is no create form for pathways, and the remote-cluster mint flow returns
only a raw token without the surrounding leaf configuration.

This feature reorganizes the console around a single **Resources** area and adds guided creation flows
for Relays, Pathways, and Remote Clusters, plus a new connector-agent (bot) inventory. The largest piece
of new backend engineering is a **dynamic node-join-token store**: today relay joins validate against a
fixed list of configured tokens (`crates/join::TokenValidator`), so there is no way to mint a per-relay
token with a chosen expiry. A backend-keyed token store (mirroring the existing
`pw_federation::FederationTokens` pattern) is added and `TokenValidator` is taught to consult it, plus a
small **relay-definition record** so a created relay is stored in the cluster, its YAML can be
regenerated, and it can be reconciled with the live tunnel pool once it connects. The remaining flows
reuse existing machinery: pathway creation calls the orchestrator's existing `create`; the
remote-cluster flow enhances the existing `federation_mint_token` to also return the non-secret
connection parameters a leaf needs.

A cross-cutting concern shapes the work: every minting/creation flow is exposed through *both* the web
console (`/admin/v1`, session + CSRF) and the auth service (`/auth/v1`, cert-authed, the
`pathwardctl` door), with the actual logic living in a shared crate that both call — never duplicated.
This mirrors the existing federation precedent (`pathwardctl federation token` and the SPA both call
`pw_federation::FederationTokens::mint`). Per Requirement 9, this is not limited to the new flows: all
operations currently reachable from both interfaces are unified onto shared cores (`crates/adminops`),
removing duplicated handler logic and copy-pasted helpers already drifting between the two services
(e.g. `random_token()` and the default-TTL constant copy-pasted in both, and `create_lock` accepting
`ttl_secs` on the CLI side but not the web side).

## User Need

Cluster administrators need a single place in the console to see how much infrastructure (relays,
connector agents, pathways, remote clusters) is connected to their cluster, and to actually provision
new relays, pathways, and remote-cluster join configs from the UI instead of hand-editing static server
configuration or shelling out to the CLI — while operators of these admin/CLI surfaces need the two
front doors (web and `pathwardctl`) to never drift in validation, behavior, or audit trail.

## Design

### Architecture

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

### Unified command cores (CLI + web)

Per Requirement 9, every operation reachable from both the auth service (`/auth/v1`, the `pathwardctl`
door) and the webadmin service (`/admin/v1`, the SPA door) gets a single shared implementation; the two
handlers become thin adapters. A shared crate **`crates/adminops`** (no service dependencies; depends
only on the domain stores/traits — `pw-rbac`, `pw-locks`, `pw-audit`, `pw-federation`,
`pw-pathways-svc`, `pw-backend`, `pw-errs`) exposes one function per operation. Each takes the domain
handles it needs plus the **actor** (acting admin username) and the request, performs validation +
mutation + side effects, **emits the audit event itself** (so the event kind and fields are identical
from either door), and returns the domain result:

```rust
pub mod roles {            // create / list / delete  → over Arc<dyn RoleStore> + Arc<dyn Log>
pub mod locks {            // create (with ttl_secs) / delete / list
pub mod audit_ops {        // search(kind, limit)
pub mod federation {       // mint_token (enriched), list_remote/list_trusted, delete_remote/delete_trusted
pub mod pathways_ops {     // list / get / create / terminate (wrapping the Orchestrator)
pub fn random_token() -> Result<String>;   // the one copy, replacing both services' duplicates
```

The **handlers stay per-service** and keep what is genuinely interface-specific: authn/authz (auth
verifies the admin certificate via `require_admin(headers)`; webadmin relies on session middleware +
CSRF and the `Caller` extension), and presentation projection (interface-specific DTOs stay in the
adapter — e.g. webadmin maps `StoredRole` to `RoleDto { origin, editable }` and computes
`RemoteClusterDto.online` from its `RelayPool`, which the auth service does not have).

Operations migrated onto shared cores: federation mint token (`adminops::federation::mint_token`,
enriched response from both doors), federation list/delete, roles create/list/delete, locks
create/delete/list (web gains `ttl_secs` support), audit search, pathways list/get/create/terminate
(web gains create), relay provisioning + token (`relayprov::provision_relay`, built unified from the
start), and `random_token()`. SCIM is explicitly **not** merged — the auth `/scim/v2/*` endpoints are
the inbound SCIM provisioning protocol while the webadmin user/group endpoints are admin-driven CRUD
over the same `/scim_users/`+`/usergroups/` keyspace; only the shared keyspace read/write helpers move
into `adminops`. Audit actor tagging is standardized on `actor` across both interfaces (today auth uses
a custom `admin` field while webadmin uses `actor`).

### Components and Interfaces

**1. `crates/join` — dynamic node-join-token store (NEW).** `NodeTokenStore` over `Arc<dyn Backend>`,
keyspace `/node_join_tokens/`:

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
    pub async fn mint(&self, secret: &str, record: NodeTokenRecord) -> Result<()>;   // single-use, keyed by sha256(secret)
    pub async fn consume(&self, secret: &str) -> Result<NodeTokenRecord>;             // fetch + delete; NotFound/expired → AccessDenied
}
```

`TokenValidator` gains an **optional** dynamic store; validation tries the static list first (unchanged
behavior), then the dynamic store:

```rust
pub struct TokenValidator { tokens: Vec<AllowedToken>, backend: Arc<dyn Backend>, dynamic: bool }
impl TokenValidator {
    pub fn new(tokens, backend) -> Self;          // dynamic = false (unchanged default)
    pub fn with_dynamic(mut self, on: bool) -> Self;
}
// validate(): if no static match and dynamic enabled, hash ctx.token → NodeTokenStore.consume().
//   On success enforce expiry + node/bot-name allowlists and return Granted.
```

**2. `crates/relayprov` — shared relay-provisioning core (NEW).** The single source of truth for
"create a relay", depending only on `pw-join`, `pw-backend`, `pw-errs`, `serde`, `serde_yaml` (no
service deps, so both `services/auth` and `services/webadmin` use it). Owns the relay-def record, the
YAML generator, and the orchestration that validates input → mints a node token → persists the def:

```rust
const RELAY_DEF_PREFIX: &str = "/relay_defs/";

pub struct AppEntryDto { pub name: String, pub uri: String, pub tcp_ports: Vec<u16> }
pub struct RelayDef { pub node_name: String, pub roles: Vec<String>, pub apps: Vec<AppEntryDto>, pub created_at_unix: u64 }
pub struct ProxyParams { pub proxy_addr: String, pub proxy_sni: String }
pub struct ProvisionRelayReq { pub node_name: String, pub roles: Vec<String>, pub apps: Vec<AppEntryDto>, pub ttl_secs: u64 }
pub struct ProvisionRelayOut { pub token: String, pub yaml: String }   // token shown once

pub async fn provision_relay(backend: Arc<dyn Backend>, req: ProvisionRelayReq, proxy: &ProxyParams) -> Result<ProvisionRelayOut>;
pub fn render_relay_yaml(def: &RelayDef, proxy: &ProxyParams) -> Result<String>;

pub const MIN_TTL: u64 = 300;
pub const MAX_TTL: u64 = 7 * 24 * 3600;
```

The token is minted **before** the def create, so a def-create race leaves only a self-expiring orphan
token, never a half-created relay. Both service handlers become thin: authn/authz + audit tagging +
call `relayprov::provision_relay`.

**3. `services/webadmin` + `services/auth` — endpoints (two doors, one core).** Web console routes
(behind `require_admin`):

| Method/Path | Handler | Core it calls |
|---|---|---|
| `GET /admin/v1/resources/summary` | `resources_summary` | pool/bots/orch/trust counts |
| `GET /admin/v1/connector_agents` | `connector_agents` | `/bots/` range read |
| `POST /admin/v1/relays` | `create_relay` | `relayprov::provision_relay` |
| `GET /admin/v1/relays/defs` | `list_relay_defs` *(optional)* | relay-def range read |
| `POST /admin/v1/pathways` | `create_pathway` | `orch.create` |
| `POST /admin/v1/federation/tokens` | `federation_mint_token` (enhanced) | `pw_federation` + leaf params |

Auth service routes (cert-authed admin — the CLI's door): `POST /auth/v1/relays` →
`relayprov::provision_relay` (returns `{token, yaml}`); `GET /auth/v1/relays/defs` *(optional)*;
`POST /auth/v1/federation/tokens` *(existing, enhanced)*.

Key DTOs:

```rust
struct ResourceSummary { relays: usize, connectors: usize, pathways: usize, remote_clusters: usize }
struct ConnectorAgentDto { name: String, impersonate_roles: Vec<String>, last_join_unix: u64, online: bool }
struct CreateRelayReq { node_name: String, roles: Vec<String>, apps: Vec<AppEntryDto>, ttl_secs: u64 }
struct CreateRelayResp { token: String, yaml: String }  // token shown once; yaml has NO token
struct FederationTokenDto { token: String, cluster_name: String, root_addr: String, tunnel_addr: String }
```

`resources_summary` computes each count independently (relays = `ClusterNode`-kind entries in
`state.relays.list()`; connectors = bot records under `/bots/`; pathways = `orch.list_all().len()`;
remote_clusters = `trust_store.list_remote().len()`) so the UI can show a per-card error.
`connector_agents` range-reads `/bots/` (`BotRecord { name, permitted_roles, last_join_time }`) into
`ConnectorAgentDto`, with `online` as a best-effort heuristic. `create_relay`/`provision_relay` are thin
wrappers: authn/authz, `relayprov::provision_relay(backend, req, proxy)`, then audit
(`relay.created` + `relay.token_minted`). `create_pathway` synthesizes a `CertIdentity` from the admin
`Caller`, builds a `CreateReq` from `CreatePathwayReq`, calls `orch.create(&owner, req)`, and surfaces
the final status (blocks until `Ready` or fails closed within `readiness_timeout`). The enriched
`federation_mint_token` response applies to both doors so `pathwardctl federation token` and the SPA get
the same `cluster_name`/`root_addr`/`tunnel_addr` fields.

**4. State additions.** `AdminState` gains `proxy_public_addr`/`proxy_sni` (populated in
`pathward-server` from `pw_config::Root` proxy section); the auth `AppState` already carries the
equivalent coordinates. The relay YAML is rendered by `relayprov::render_relay_yaml`
(`RelayConfig`-shaped, field names matching `bins/relay`), with a comment header noting the join token
is supplied separately and never embedded.

**5. `bins/pathward-server` wiring.** Enable the dynamic token path:
`TokenValidator::new(static_tokens, backend).with_dynamic(true)` on the validator the auth `join`
handler uses (same backend, no new plumbing) — this is what makes a relay-minted token actually
accepted at join. Populate `AdminState`/auth `AppState` proxy coordinates from config.

**6. `bins/pathwardctl` — CLI surface.** A new `relay` subcommand mirroring `federation`:

```text
pathwardctl relay create --node-name r1 --role node,app,proxy \
    --app echo=tcp://127.0.0.1:9000 [--app web=http://127.0.0.1:8080] --ttl-secs 3600
    → POST /auth/v1/relays {node_name, roles, apps, ttl_secs}
    → prints the YAML and the one-time token
pathwardctl relay ls          → GET /auth/v1/relays/defs        (optional)
```

`--app name=uri` parsing mirrors the existing `--map`/`--allow` parsers. The CLI is a thin HTTP client
over the same auth endpoint that the web console uses via `relayprov`, so one code path drives both
doors.

**7. Frontend (`services/webadmin/ui/`).** Nav (`+layout.svelte`) replaces flat Relays/Connectors/
Pathways/Remote-or-Trusted entries with a nested "Resources" group (4 children: Relays, Connectors,
Pathways, Remote/Trusted Clusters), expanding when the group or a child route is active; the
leaf/root mutual-exclusivity is preserved by swapping only the 4th child. New routes:
`resources/+page.svelte` (summary cards from `GET /resources/summary`) and
`connector-agents/+page.svelte` (`DataTable` over `GET /connector_agents`). Enhanced existing pages:
`relays/+page.svelte` gains an **Add Relay** dialog (node name, roles CSV, apps repeater, bounded
token-validity `Select`) → `POST /relays` → result dialog with token (once, copy) and YAML (copy +
download); `pathways/+page.svelte` gains an **Add Pathway** dialog (backend select defaulting to the
cluster default, spec fields, roles CSV) → `POST /pathways`; `remote-clusters/+page.svelte` extends the
mint flow into a form (leaf name, optional role map, token-validity `Select`) → `POST
/federation/tokens` → result dialog assembling a Helm `federation:` snippet and a `pathwardctl
federation join` invocation (token marked secret, excluded from any persisted snippet).

### Data Models

| Record | Key | Fields | Lifecycle |
|---|---|---|---|
| `NodeTokenRecord` | `/node_join_tokens/<sha256(secret)>` | roles, impersonate_roles, allowed_node_names, allowed_bot_names, kind, expires_at_unix | created by `create_relay`; deleted on first `consume` (single-use); expired tokens denied |
| `RelayDef` | `/relay_defs/<node_name>` | node_name, roles, apps[], created_at_unix | created by `create_relay`; read for reconcile/regenerate |
| `BotRecord` *(existing)* | `/bots/<name>` | name, permitted_roles, last_join_time | read by `connector_agents` |
| `RemoteCluster` *(existing)* | `/remote_clusters/<leaf>` | name, leaf_host_ca_pems, enabled, created_at | listed for summary + page |

Token-validity options (bounded): 1 hour, 12 hours, 24 hours, 7 days. Server clamps `ttl_secs` to
`[300, 7*24*3600]`; `0` → default (1 hour); a value outside the range is rejected (`bad_parameter`).

### Error Handling

All new endpoints return the existing `AdminError` wrapper → JSON `{error}` with proper status.
Duplicate relay name → `409 AlreadyExists` via `ensure_absent` (no token minted). Invalid input (empty
node name, malformed app, out-of-range TTL) → `400 bad_parameter`. `federation_mint_token` keeps the
`persistent_ca` guard (`400` when dev/no stable key). `create_pathway` returns `404 not_found` when
`state.pathways` is `None`; orchestrator failures surface as errors to the UI, bounded by
`readiness_timeout`. Summary counts are computed best-effort per field; a total failure shows an error
state on the summary page.

**Known limitation — connector-agent online state.** Connector agents (bots) join once and then renew
certs; they do not register a named reverse tunnel in `RelayPool` the way relays/leaves do, so there is
no authoritative live-tunnel signal for a bot. `ConnectorAgentDto.online` is a best-effort heuristic
derived from `last_join_time` freshness, and the page surfaces last-seen as the primary truth rather
than presenting liveness as a hard guarantee.

## Constraints

- **Security/secrets**: every new endpoint requires admin authorization via `require_admin` and
  enforces CSRF double-submit on mutations; every mutating endpoint emits an audit event recording
  actor and target but never the secret value; generated tokens/keys are stored only as a hash (or not
  at all) and the plaintext is returned exactly once, never logged and never embedded in any generated
  YAML/config artifact or ConfigMap-style output; relay token store and relay-definition records persist
  in the cluster backend so consumption/expiry survives a server restart.
- **Code quality**: no `unwrap`/`expect`/`panic!` in non-test paths (`scripts/check-no-panic.sh` clean);
  `cargo clippy --workspace --all-targets -- -D warnings` clean and `#![forbid(unsafe_code)]` in effect
  for affected crates; new behavior covered by test-first Rust unit/integration tests, `cargo test
  --workspace` passing; SvelteKit UI changes require rebuilding embedded assets so
  `embedded_assets_contain_index` passes; affected DESIGN.md/README docs updated, no secret introduced
  into any ConfigMap.
- **Risks/trade-offs**: the dynamic-token grant must produce exactly what the auth `join` handler
  expects (mitigated by a cross-crate test plus an explicit `kind: Node` so node tokens can never be
  used for trusted-cluster joins); `orch.create` blocks the pathway-create request until ready or
  `readiness_timeout` (acceptable for mock/default backend, flagged as a future risk for real VM
  backends); connector liveness is best-effort only, mitigated by surfacing "last seen" and explicit
  page copy; the nav refactor touches the shared layout used by every page, mitigated by keeping child
  hrefs pointed at existing routes; migrating existing duplicated operations into `crates/adminops`
  touches handlers in both services at once, mitigated by keeping DTO projection in each adapter,
  behavior-preservation except explicitly-listed convergences, parity tests, and sequencing the
  migration after the new relay/connector work.
- **Out of scope**: editing or deleting relay definitions after creation (beyond what the live tunnel
  pool reflects); reworking the SSO/OIDC identity-connector page (it remains where it is, unaffected);
  cross-cluster RBAC correctness for non-app resources; changes to the end-user `pathward` client;
  moving single-interface operations (CA rotation, certificate issuance, browser session/login
  bootstrap, SCIM provisioning protocol endpoints) into the shared core; making relay/pathway state
  durable beyond existing backend semantics (the dev in-memory backend remains ephemeral).

## Rationale

- **Mirror `FederationTokens`, don't reuse it.** Federation tokens are `TokenKind::TrustedCluster` and
  carry no role payload (trust is established by the handshake); node tokens must carry
  `roles`/`impersonate_roles`/`allowed_node_names`/`kind=Node`, so they need their own record type and
  keyspace, even though the store mechanics (hash-as-key, single-use via atomic create/delete, TTL on
  consume, restart survival) are identical in spirit.
- **Hash-keyed dynamic tokens, not bcrypt-over-all.** The static `TokenValidator` runs bcrypt against
  every configured token for constant-time matching of the shared token; dynamic per-relay tokens are
  instead looked up by `sha256(secret)` as the backend key (O(1)), exactly like `FederationTokens`, and
  the plaintext is never stored.
- **Nav nesting is a presentation change.** Child links point at existing routes, avoiding moving most
  page files; only two new routes (summary + connector-agents) are added.
- **Reuse the orchestrator's `create`.** It already enforces RBAC, quotas, capability validation, and
  identity injection, so the admin endpoint just synthesizes a `CertIdentity` from the admin caller and
  calls it — no new pathway lifecycle logic.
- **Shared cores over duplicated handlers.** Unifying minting/creation logic into `relayprov` and
  `crates/adminops` (rather than each service re-implementing it) ensures the two front doors (web and
  CLI) never drift in validation, behavior, or audit, and a fix applies to both at once; this follows
  the existing federation precedent where both doors already call `pw_federation::FederationTokens::mint`.

## Alternatives

- **Reusing `FederationTokens` for node tokens** was considered and rejected because federation tokens
  carry no role payload and are a different `TokenKind`; node tokens need their own record shape, so a
  new `NodeTokenStore` was built instead (mirroring the same mechanics).
- **Bcrypt-matching dynamic tokens against a list** (as the static `TokenValidator` does) was rejected
  in favor of hash-keyed O(1) lookup (`sha256(secret)` as backend key), consistent with how
  `FederationTokens` already works.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-NMRHCDB6FY7H

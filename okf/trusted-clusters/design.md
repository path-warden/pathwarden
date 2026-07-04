---
type: "API Reference"
title: "Design Document — Trusted Clusters (root–leaf federation)"
description: "This feature adds a Teleportstyle root–leaf trust topology to Pathwarden. A leaf cluster establishes a onedirectional trust relationship with a root cluster so that users who aut"
resource: "trusted-clusters/design.md"
tags:
  - "trusted"
  - "clusters"
  - "design"
  - "document"
  - "root"
  - "leaf"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document — Trusted Clusters (root–leaf federation)

> [!summary]
> Reading the code revealed that the current CA is fully ephemeral regardless of PATHWARDENCRYPTIONKEY: CertAuthority::new() always calls generatetlsca / generatejwtca / generatesshca, and nothing...

## Overview

This feature adds a Teleport-style **root–leaf** trust topology to Pathwarden. A **leaf**
cluster establishes a one-directional trust relationship with a **root** cluster so that
users who authenticate to root can reach resources owned by the leaf. The relationship is
**leaf-initiated** (the leaf admin creates a trusted-cluster record carrying a root-issued
single-use token), trust is established by a **CA exchange**, and the leaf maintains a
**persistent outbound reverse tunnel** to root for NAT traversal. At request time the root
issues a short-lived cert carrying a new `RouteToCluster` extension and bridges the
connection over the tunnel; the leaf validates the root-signed cert, **maps root roles to
local roles**, and runs its own RBAC before bridging to the target resource.

The design reuses Pathwarden's existing primitives almost everywhere:

| Need | Reused primitive |
| --- | --- |
| Outbound tunnel transport | `crates/tunnel` (`connect_proxy`/`serve_relay`, `RelayPool`) over ALPN `pathward-tunnel-tls` |
| Single-port ingress / ALPN routing | `services/proxy` `Ingress`, `crates/mux` |
| CA, multi-key graceful rotation | `crates/ca` (`Issuer`, `CaType`, `ca_certs`) |
| Identity from cert OIDs | `crates/identity` (`CertIdentity`, custom OIDs) |
| Deny-by-default authorization | `crates/rbac` (`Checker`, `DynamicChecker`) |
| Single-use tokens, rate limiting | `crates/join` (`TokenValidator`, atomic `Backend::create`) |
| Persisted records | `Backend` keyspace + atomic `create`/`compare_and_swap` |
| Admin console + CSRF + audit | `services/webadmin` |

New work is concentrated in: a new `crates/federation` crate (records, role map, trust store,
handshake logic), a `RouteToCluster` cert OID, a role-mapping step in the leaf authorization
path, a **dynamic tunnel client-cert verifier** on the root ingress, **CA-key persistence**
(Requirement 14), and admin/CLI surfaces.

### Scope-shaping finding (must read)

Reading the code revealed that the current CA is **fully ephemeral regardless of
`PATHWARD_ENCRYPTION_KEY`**: `CertAuthority::new()` always calls `generate_tls_ca` /
`generate_jwt_ca` / `generate_ssh_ca`, and nothing persists or reloads the sealed keys; the
server binary also wires only `MemoryBackend`. The `Encryptor::ephemeral` flag only reports
whether the *sealing key* was random — it does not make the CA durable. Therefore
Requirement 14 ("persistent CA as default; required for trusted clusters") cannot be met by
setting an env var alone. It requires three concrete things, all in this design:

1. **CA-key persistence** — load-or-generate sealed CA keys from a durable backend.
2. **A durable backend, defaulting to SQLite.** `pw-backend-sqlite` (`SqliteBackend::open`)
   already exists and passes the `run_conformance` suite; the binary just never selects it. We
   make **SQLite the default persistent store** (file under the configured `data_dir`), with
   `MemoryBackend` used only under the dev flag. Postgres/Dynamo remain opt-in via config for
   larger deployments — no core change, same `Backend` trait.
3. **A `persistent` signal** derived from (sealing key is stable) ∧ (backend is durable) ∧
   (CA keys are loaded/persisted), exposed to the trust-establishment path so trust is
   refused on an ephemeral cluster (Requirement 14.4, 2.8).

This is real, bounded work and is sequenced first in the task plan because federated trust is
meaningless without it.

## Architecture

### Trust establishment (leaf-initiated, one-directional)

```mermaid
sequenceDiagram
    participant LA as Leaf admin
    participant L as Leaf cluster (auth)
    participant R as Root cluster (auth)
    Note over R: Root admin mints single-use<br/>trusted_cluster token (Req 1)
    LA->>L: create trusted_cluster{root_addr, tunnel_addr, token, role_map}
    L->>R: GET /auth/v1/ca/certs (TOFU pin root CA) (Req 2.2)
    L->>R: POST /auth/v1/federation/join {token, leaf_name, leaf_host_ca_pems}
    R->>R: validate token (kind=trusted_cluster, single-use) (Req 1)
    R->>R: persist /remote_clusters/<leaf>{leaf_host_ca, enabled} (Req 2.4)
    R-->>L: {root_user_ca_pems, root_host_ca_pems} (Req 2.3)
    L->>L: persist /trusted_clusters/<root>{root_user_ca, root_host_ca, role_map} (Req 2.4)
    Note over L,R: token consumed (Req 2.5); audit on both sides (Req 2.7)
    L->>R: dial tunnel_addr, ALPN pathward-tunnel-tls, leaf-host-CA cert (Req 3.1)
    R->>R: verify against /remote_clusters/<leaf> host CA; register leaf/<leaf> in RelayPool (Req 3.2-3.3)
```

Only **public** CA certs cross the boundary. The leaf sends only its **host** CA (tunnel
auth); root sends its **user** CA (validate routed user certs) and **host** CA (authenticate
the root proxy in the tunnel). Root never receives a leaf user CA — that is what makes trust
one-directional (Requirement 12).

### Cross-cluster access at request time

```mermaid
sequenceDiagram
    participant U as Root user
    participant RP as Root proxy
    participant RA as Root auth
    participant LP as Leaf proxy (tunnel SSH server)
    participant LA as Leaf auth
    participant T as Target resource
    U->>RP: access --cluster=leaf <resource>
    RP->>RA: issue cert (RouteToCluster=leaf) (Req 5.1)
    RA->>RA: root cluster-access gate (Req 8.2): role allows routing to leaf?
    RA-->>RP: short-lived cert, RouteToCluster=leaf, capped TTL (Req 5.2)
    RP->>RP: lookup RelayPool["leaf/leaf"]; 404 -> "cluster unavailable" (Req 5.3)
    RP->>LP: open channel over tunnel; bridge user connection (Req 5.3)
    LP->>LA: validate cert vs stored root USER CA (Req 5.4)
    LA->>LA: role_map(root_roles) -> local_roles (Req 4)
    LA->>LA: RBAC check on local_roles for resource+action (Req 5.4)
    LA-->>LP: allow/deny (+ leaf audit) (Req 5.6, 5.8)
    LP->>T: bridge to target via leaf RelayPool (Req 5.5)
```

Two independent gates protect the leaf: the **root-side cluster-access gate** (Req 8) decides
whether the user may route to the leaf at all, and the **leaf-side role map + RBAC** (Req 4,
5) decides what the user may do once there. Both must pass.

### Component placement

```mermaid
flowchart TB
    subgraph newcrate["crates/federation (new: pw-federation)"]
      TR["TrustStore (backend-backed)<br/>TrustedCluster / RemoteCluster records"]
      RM["RoleMap + map_roles()"]
      HS["handshake: join_root() / accept_leaf()"]
      DV["DynamicClientCaVerifier<br/>(remote leaf host CAs)"]
    end
    subgraph existing["extended existing crates"]
      ID["pw-identity: OID_ROUTE_TO_CLUSTER<br/>+ route_to_cluster field"]
      CA["pw-ca: load_or_init persistence<br/>+ is_persistent()"]
      CAJOIN["pw-join: TokenKind::TrustedCluster"]
      PROXY["pw-proxy: route RouteToCluster -> RelayPool leaf channel<br/>+ dynamic tunnel verifier"]
      AUTH["pw-auth: /federation/* routes<br/>+ leaf identity acceptance + role mapping"]
      WEB["pw-webadmin: trusted/remote cluster views"]
    end
    subgraph bins["bins"]
      SRV["pathward-server: durable backend select,<br/>CA persistence, dev flag, leaf tunnel dialer"]
      CTL["pathwardctl: token / apply / list"]
      CLI["pathward: --cluster routing"]
    end
    newcrate --> existing --> bins
```

## Components and Interfaces

### 1. `crates/federation` (new crate `pw-federation`)

Houses everything federation-specific so the trust model is testable in isolation and existing
crates take only minimal additive changes.

```rust
// records.rs
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleMapEntry { pub remote: String, pub local: Vec<String> }

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RoleMap(pub Vec<RoleMapEntry>);

/// Leaf-side record: a root this cluster trusts.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrustedCluster {
    pub name: String,                 // root cluster name (key)
    pub root_proxy_addr: String,      // for handshake (HTTPS/auth)
    pub tunnel_addr: String,          // for the reverse tunnel
    pub enabled: bool,
    pub role_map: RoleMap,
    pub root_user_ca_pems: Vec<String>,   // public; validate routed user certs
    pub root_host_ca_pems: Vec<String>,   // public; authenticate root proxy in tunnel
    pub created_at: SystemTime,
}

/// Root-side record: a leaf connected to this cluster.
#[derive(Clone, Serialize, Deserialize)]
pub struct RemoteCluster {
    pub name: String,                 // leaf cluster name (key)
    pub leaf_host_ca_pems: Vec<String>,   // public; verify the leaf tunnel cert
    pub enabled: bool,
    pub created_at: SystemTime,
}
```

Keyspace (existing `Backend` conventions, mirrors `/roles/<name>`):

| Key | Side | Value |
| --- | --- | --- |
| `/trusted_clusters/<root_name>` | leaf | `TrustedCluster` JSON |
| `/remote_clusters/<leaf_name>` | root | `RemoteCluster` JSON |
| `/join_tokens/used/<sha256>` | root | single-use marker (existing) |

Tunnel **liveness** is in-memory, derived from `RelayPool::contains("leaf/<name>")` plus the
pool's `connected_at`, not persisted (a restart legitimately drops tunnels).

```rust
// store.rs — atomic, fail-closed, mirrors BackendRoleStore patterns
pub struct TrustStore { backend: Arc<dyn Backend> }
impl TrustStore {
    pub async fn create_trusted(&self, tc: TrustedCluster) -> Result<()>;   // Backend::create (no clobber)
    pub async fn get_trusted(&self, root: &str) -> Result<Option<TrustedCluster>>;
    pub async fn list_trusted(&self) -> Result<Vec<TrustedCluster>>;
    pub async fn set_trusted_enabled(&self, root: &str, on: bool) -> Result<()>; // compare_and_swap
    pub async fn delete_trusted(&self, root: &str) -> Result<()>;
    // symmetric create/get/list/set_enabled/delete for RemoteCluster
}
```
Name validation reuses the `/roles` approach (reject empty / non-`[A-Za-z0-9_-]`) so a cluster
name can never escape its key prefix.

```rust
// rolemap.rs — pure function, the security-critical translation
/// Translate root role names to leaf-local role names: union of every matching entry's
/// `local`. Unmatched remote roles contribute nothing (Req 4.3). Result may be empty (caller
/// denies, Req 4.5). Matching = exact OR `*` glob, deterministic, order-independent (Req 4.6).
pub fn map_roles(role_map: &RoleMap, remote_roles: &[String]) -> Vec<String>;
```

```rust
// handshake.rs
/// Leaf side: perform the join against the root, returning the exchanged root CAs.
pub async fn join_root(http: &HttpClient, root_addr: &str, token: &str,
    leaf_name: &str, leaf_host_ca_pems: Vec<String>) -> Result<JoinAccepted>;
pub struct JoinAccepted { pub root_user_ca_pems: Vec<String>, pub root_host_ca_pems: Vec<String> }
```

```rust
// verifier.rs — dynamic mTLS trust for inbound leaf tunnels (root side)
/// A rustls ClientCertVerifier whose trust anchors are the union of the cluster's own CA and
/// every ENABLED RemoteCluster's host CA. Rebuilt (ArcSwap) whenever a remote cluster is
/// added/enabled/disabled/deleted, so revocation takes effect with no restart (Req 3.2, 3.7, 7.2).
pub struct DynamicClientCaVerifier { anchors: ArcSwap<RootCertStore> }
impl DynamicClientCaVerifier {
    pub fn reload(&self, own_ca_pems: &[String], remotes: &[RemoteCluster]);
}
```

### 2. `crates/identity` — `RouteToCluster` extension

Additive, following the exact pattern of `OID_ROUTE_TO_APP`:

```rust
pub const OID_ROUTE_TO_CLUSTER: &str = "1.3.9999.1.7";   // value: UTF-8 cluster name
// CertIdentity gains:
pub route_to_cluster: Option<String>,
```
`parse_cert_der` reads the OID into `route_to_cluster`. Identity still comes only from the
cert (Requirement 13.4). `RouteToApp` already has a `cluster` field for *intra*-cluster app
routing; `RouteToCluster` is the distinct top-level "send this request to leaf X" marker.

### 3. `crates/ca` — persistence and the `is_persistent` signal

```rust
impl CertAuthority {
    /// Load sealed CA keys (tls/jwt/ssh) from the backend under `/ca/<type>`; if absent,
    /// generate, seal with `enc`, and persist. On restart with the same backend + stable
    /// `PATHWARD_ENCRYPTION_KEY`, the same CA keys are restored — so a leaf's stored copy of
    /// root's user CA stays valid (Requirement 14).
    pub async fn load_or_init(cluster: impl Into<String>, enc: Encryptor,
                              store: Arc<dyn Backend>) -> Result<Self>;
}
```
`CertAuthority::new()` is retained for tests/dev. Persistence stores the sealed key bytes
(`enc.seal(...)`) as the backend value; reload opens them with the same `enc`. If the sealing
key changed, `open` fails (AccessDenied) — surfaced as a clear "encryption key changed;
CA cannot be decrypted" startup error rather than a silent regenerate.

The `persistent` determination is composed in the binary, not in `pw-ca` (which does not know
backend durability): `persistent_ca = !enc.ephemeral && backend.is_durable() && ca_keys_loaded_or_persisted`.
A small `BackendKind { Memory, Sqlite, Postgres, Dynamo }` (durable = not Memory) is added to
the backend selection in the binary and surfaced as `is_durable()`. The **default is
`Sqlite`** (durable); `Memory` is chosen only under the dev flag.

### 4. `crates/join` — token kind

```rust
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind { #[default] Node, TrustedCluster }   // existing tokens default to Node
// AllowedToken gains `pub kind: TokenKind`; Granted gains `pub kind: TokenKind`.
```
The federation join handler requires `granted.kind == TrustedCluster` and every existing join
path requires `granted.kind == Node` (Requirement 1.2). Single-use + expiry + rate limiting
are unchanged (already enforced by `TokenValidator`).

### 5. `services/auth` — federation endpoints + leaf-side acceptance

New routes under the auth router (ALPN `pathward-auth`):

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/auth/v1/federation/tokens` | POST | admin cert | Mint single-use `trusted_cluster` token; returns plaintext once (Req 1.1, 11.1) |
| `/auth/v1/federation/join` | POST | token | Root accepts a leaf: validate token, persist `RemoteCluster`, return root user+host CA PEMs (Req 2.3–2.5) |
| `/auth/v1/federation/remote_clusters` | GET | admin cert | List remote clusters + tunnel status (Req 10.1, 11.3) |
| `/auth/v1/federation/remote_clusters/:name` | DELETE | admin cert | Revoke a leaf (Req 7.2) |

Leaf-side authorization integration (the request-time path, Req 5.4): a thin
`federation::authorize` helper wraps the existing `Checker`. Given a `CertIdentity` whose
signing CA is a trusted root's user CA, it (a) looks up the `TrustedCluster` by the cert's
`cluster` field, (b) `map_roles` to local roles, (c) constructs a local `Identity` with the
mapped roles and the original traits, and (d) calls the existing `Checker::check_access`. If no
`TrustedCluster` matches the signing root, or the mapped role set is empty, it denies
(fail-closed, Req 4.5, 13.3).

### 6. `services/proxy` — routing + dynamic tunnel trust

- **Inbound leaf tunnels:** the proxy's `tunnel_cfg` client verifier becomes the
  `DynamicClientCaVerifier`. On a verified tunnel connection whose cert `cluster` names an
  enabled remote cluster, register the SSH handle in `RelayPool` under `leaf/<cluster>` (the
  existing `RelayKind::of` is extended to classify a `leaf/` prefix, alongside `pathway/`).
- **Outbound routing:** when a user connection carries `route_to_cluster = leaf`, the proxy
  resolves `RelayPool` key `leaf/<leaf>` and bridges via `open_raw` (the payload is the user's
  own authenticated TLS to the leaf proxy — the leaf re-validates the cert, so no cert header
  is injected). Missing key → `Error::unavailable("cluster <leaf> offline")` (Req 5.3).

### 7. `bins/pathward-server` — wiring

- Add `--dev` / `PATHWARD_DEV=true` (default **off**). Off ⇒ require durable backend +
  non-ephemeral key, else refuse to start (Req 14.1). On ⇒ allow `MemoryBackend` +
  ephemeral key, warn, and **disable federation** (Req 14.2).
- **Backend selection defaults to SQLite.** Production (dev off) opens
  `SqliteBackend::open("<data_dir>/pathwarden.db")` — `data_dir` already exists in
  `ProxyConfig`; default it (e.g. `/var/lib/pathwarden`) when unset and create it on startup.
  Config/env may select Postgres/Dynamo instead. Under `--dev`, use `MemoryBackend` (or
  `SqliteBackend::memory()` for parity testing). The chosen backend is passed to
  `CertAuthority::load_or_init(.., backend)` so CA keys persist in the same store as all other
  cluster state.
- Construct `TrustStore`, `DynamicClientCaVerifier` (seeded from existing remote clusters),
  and — for any enabled `TrustedCluster` — spawn a **leaf tunnel dialer** task: a supervised
  loop that issues itself a leaf-host-CA tunnel cert, dials each root's `tunnel_addr` with ALPN
  `pathward-tunnel-tls`, runs `serve_relay`, and reconnects with bounded exponential backoff
  (Req 3.1, 3.4, 3.6). This mirrors the existing relay bin's connect loop.
- Compute `persistent_ca` and place it (plus `TrustStore`) into `AuthState` and `AdminState`.

### 8. `services/webadmin` + CLIs

- Console: a **Remote clusters** view (root) and a **Trusted clusters** view (leaf) using the
  existing data-table; mint-token action shows the token once (Req 10.3); enable/disable/delete
  are admin-gated, CSRF-protected, audited (Req 10.4) — identical plumbing to the roles views.
- `pathwardctl`: `federation token`, `federation apply <file>`, `federation ls`.
- `pathward`: `--cluster <leaf>` requests a `RouteToCluster` cert and routes via the
  cross-cluster flow; distinguishes "unknown cluster" from "offline" (Req 11.5).

## Data Models

Already specified above (`TrustedCluster`, `RemoteCluster`, `RoleMap`, `TokenKind`,
`RouteToCluster`). All records are JSON-serialized `Backend::Item` values, written with
`create` (no clobber on establish) and mutated with `compare_and_swap` (no lost updates on
enable/disable), matching `BackendRoleStore`. No private key material is ever stored in a
federation record — only public CA PEMs.

CA persistence keyspace:

| Key | Value |
| --- | --- |
| `/ca/tls` | sealed TLS CA key(s) + cert PEM(s), newest-last (preserves rotation history) |
| `/ca/jwt` | sealed JWT CA key(s) + public PEM(s) |
| `/ca/ssh` | sealed SSH CA key(s) + public OpenSSH |

Rotation (`Issuer::rotate`) appends and re-persists, keeping the existing newest-first
`ca_certs` grace-period semantics; CA-rotation propagation to leaves (Req 9) re-sends the
public set over the tunnel and the leaf updates its stored `root_user_ca_pems` (additive,
preserving the old key during the grace window).

## Error Handling

All new decisions are **fail-closed** (Requirement 13.3):

| Condition | Result |
| --- | --- |
| Token invalid / wrong kind / used / expired | generic `AccessDenied` ("invalid join token"), no detail leak (Req 1.5) |
| Handshake partial failure (CA fetch, network, name collision) | no record persisted; clear error; prior state intact (Req 2.6) |
| Ephemeral CA / non-durable backend at trust establishment | refuse, cite ephemeral CA (Req 2.8, 14.3) |
| Leaf tunnel cert not chaining to an enabled remote CA | reject connection (Req 3.2) |
| `RouteToCluster` for an unknown/offline/disabled leaf | `Unavailable` "cluster offline" (Req 5.3) |
| Cert signed by an untrusted/leaf user CA presented to root | `Unauthenticated` (Req 12.2) |
| Empty mapped local-role set | `AccessDenied` (Req 4.5) |
| Backend error on any trust read | propagate as denial, never allow (Req 13.3) |
| CA decrypt fails on startup (key changed) | refuse to start with explicit error (no silent regenerate) |

No secret is ever logged or audited (Requirement 13.2): tokens, sealed key bytes, and
`PATHWARD_ENCRYPTION_KEY` are excluded; audit records carry only cluster names, outcomes, and
hash prefixes.

## Testing Strategy

TDD per the project cadence; clippy + `check-no-panic.sh` clean; `#![forbid(unsafe_code)]`.

- **`map_roles` unit tests (mutation-grade):** exact match, `*` glob, no-match → empty,
  multi-role union, duplicate collapse, unknown local role passed through (RBAC later drops),
  order independence. These are the security core of Req 4.
- **TrustStore tests:** create/get/list/enable/delete round-trips over `MemoryBackend`;
  `create` rejects duplicate (no clobber); `compare_and_swap` enable/disable; name validation
  rejects path-escaping names with no write (mirrors `BackendRoleStore` tests).
- **Token kind tests:** `TrustedCluster` token rejected by node/bot/relay join; node token
  rejected by federation join; single-use consumption survives a validator rebuild (extends
  existing join tests).
- **CA persistence tests:** `load_or_init` generates then reloads identical keys over the same
  backend+key; a changed sealing key yields AccessDenied (not a fresh CA); rotation history
  survives reload. A cert issued before "restart" validates after reload.
- **Handshake tests:** in-process root+leaf over `MemoryBackend` + duplex streams — successful
  exchange persists both records and consumes the token; a bad token persists nothing on
  either side (Req 2.6); only public CAs cross (assert no private PEM in payloads).
- **Dynamic verifier tests:** a leaf cert validates only while its remote cluster is enabled;
  disabling reloads the anchor set and the next handshake/tunnel is rejected (Req 7.2).
- **Role-mapped authorization tests:** a root identity with role `admin` mapped to leaf
  `readonly` is allowed read but denied write; an unmapped root role yields deny-by-default;
  the root-side cluster gate denies routing when no role grants the leaf (Req 5, 8).
- **One-directional tests:** a leaf-user-CA-signed cert presented to the root is
  `Unauthenticated`; root stores no leaf user CA (Req 12).
- **Dev/production gate tests:** server refuses to start ephemeral without `--dev`; with
  `--dev` it starts but `create_trusted`/`accept_leaf` are refused citing ephemeral CA
  (Req 14.1–14.3); the gate flag defaults off (Req 14.5).
- **Integration (kind):** extend the existing kind harness with a second (leaf) server,
  perform the handshake, bring up the tunnel, and verify a root user reaches a leaf resource
  and is denied an unmapped action.

## Key design decisions & rationale

1. **Reuse the relay tunnel transport for the inter-cluster tunnel.** A leaf is modeled as a
   special relay registered under `leaf/<name>`. This avoids a second tunnel stack and inherits
   the tested SSH-over-mTLS multiplexing, keepalives, and `RelayPool` lifecycle. The only new
   piece is dynamic *trust* (the root must accept leaf-host-CA certs), solved by
   `DynamicClientCaVerifier`.
2. **Role mapping as a pure pre-RBAC transform.** Translating roles into a local `Identity`
   and then calling the *unchanged* `Checker` keeps one authorization algorithm and one audit
   point. The leaf's existing deny-by-default semantics give "unmapped ⇒ no access" for free.
3. **Public-CA-only exchange, asymmetric by construction.** Root never stores a leaf user CA,
   so leaf identities are structurally incapable of root access (Req 12) — enforced by data
   shape, not by a checked rule.
4. **Persistent CA as a first-class precondition.** Rather than document "set the env var,"
   the design makes durability real (persist + reload + durable backend) and refuses ephemeral
   trust at runtime, so federation cannot enter a silently-broken state.
5. **New `pw-federation` crate.** Keeps the trust model cohesive and unit-testable, and limits
   blast radius in `pw-ca`/`pw-proxy`/`pw-auth` to small additive changes.

## Risks & operational considerations (flagged)

- **CA persistence + durable backend is a prerequisite, not a side feature.** This enlarges
  the change beyond "federation glue": the server binary now defaults to the **SQLite** backend
  (the `pw-backend-sqlite` crate exists and passes conformance, but the binary currently
  hardwires `MemoryBackend`) and `pw-ca` must gain a load/persist path. Sequenced first.
  Operational implications of the default change, called out so they are not a surprise:
  - The server now writes a database file under `data_dir`; that directory must exist and be
    writable (the binary creates it). Container/Helm deployments need a mounted, persistent
    volume for `data_dir`, and a stable `PATHWARD_ENCRYPTION_KEY` (a Secret) — otherwise the
    SQLite file persists but the sealed CA keys cannot be decrypted after a key change.
  - Existing dev/test/CI invocations that relied on the ephemeral in-memory default must pass
    `--dev` (or `PATHWARD_DEV=true`) to keep the old zero-config behavior.
  - This is a single-writer embedded store; it suits a single `pathward-server` per cluster
    (the current topology). Horizontal scale-out is a Postgres/Dynamo concern, already
    supported by config and out of scope here.
- **Dynamic mTLS trust on the ingress.** Swapping the static client verifier for an ArcSwap
  one touches the security-critical handshake path; it needs careful tests that a disabled
  remote is rejected immediately (no cached anchor).
- **Cross-cluster session liveness on revocation.** Tearing down in-flight sessions within the
  lock-kill bound (Req 7.4) requires the tunnel teardown to cancel active channels; reuse the
  lock-watch cancellation mechanism rather than inventing a new one.
- **Clock skew across clusters** affects short-TTL routed certs; rely on the existing
  60-second `not_before` backdating and document a modest minimum TTL.
- **Operational complexity.** Two clusters, a tunnel, a role map, and CA rotation across a
  trust boundary are inherently more to operate than a single cluster; the admin console views
  and clear "offline vs unknown" errors are included specifically to keep this diagnosable.
- **Maintenance burden.** `DynamicClientCaVerifier` and CA persistence add long-lived
  security-sensitive surface; both are isolated behind small interfaces with focused tests to
  contain that burden.
# pathways — Design

## Purpose
The pathways service (`pw-pathways-svc`) is the backend-agnostic control plane for ephemeral compute:
it authorizes and quota-checks Pathway creates, mints each Pathway a delegated, secret-less identity,
drives the selected `pw_pathways::VmBackend` through the lifecycle state machine
(Pending → Provisioning → Ready → Terminating/Terminated/Failed), persists records via
`pw_backend::Backend`, audits every step, and reliably reclaims runtimes on expiry, owner lock,
backend failure, or shutdown. Every backend (mock, Firecracker, remote) is driven through the
*identical* orchestration logic — the service owns no hypervisor specifics. It is composed of two
faces: the synchronous `Orchestrator` API (`create`/`get`/`list`/`delete`) called from the auth-side
Pathways routes, and a background `Service` (`PathwaysSvc`) that runs the reaper / lock-enforcement /
reconcile loops under the supervisor.

The crate is hardened: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` and
`#![forbid(unsafe_code)]` are set at the crate root, so no fallible unwrap, expect, panic, or unsafe
code is permitted outside `#[cfg(test)]` modules (which `#![allow]` the unwrap/expect lints locally).

## Public API
The crate root (`src/lib.rs`) re-exports the orchestrator, its dependencies bundle and request type,
the resource policy, the readiness probes, the persisted record + store, and the background service:

```rust
pub use delegate::CaDelegator;
pub use orchestrator::{CreateReq, Orchestrator, OrchestratorDeps};
pub use policy::{EffectiveLimits, PathwayPolicy};
pub use readiness::{ImmediateReadiness, NeverReady, PoolReadiness, ReadinessProbe};
pub use record::{Pathway, PathwayStore, PATHWAY_PREFIX};
pub use service::PathwaysSvc;
```

### The Orchestrator (`src/orchestrator.rs`)
`Orchestrator` is constructed from an `OrchestratorDeps` bundle (mirroring `AuthState`'s
construction style) and holds the backend registry, record store, RBAC checker, lock store, audit
sink, delegator, readiness probe, resource policy, proxy address/SNI (stamped into the injected
identity), a `readiness_timeout`, an optional `default_backend`, and an optional live
`config: Option<Arc<pw_config::ConfigHandle>>`.

```rust
pub struct CreateReq {
    pub spec: PathwaySpec,
    #[serde(default)]
    pub roles: Vec<String>,   // roles to delegate into the Pathway
}

pub struct OrchestratorDeps {
    pub backends: BackendRegistry,
    pub store: PathwayStore,
    pub rbac: Arc<dyn Checker>,
    pub locks: Arc<dyn LockStore>,
    pub audit: Arc<dyn Log>,
    pub delegator: Arc<dyn Delegator>,
    pub readiness: Arc<dyn ReadinessProbe>,
    pub policy: PathwayPolicy,
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub readiness_timeout: Duration,
    pub default_backend: Option<String>,
    pub config: Option<Arc<pw_config::ConfigHandle>>,   // live config snapshot for runtime limits
}

impl Orchestrator {
    pub fn new(deps: OrchestratorDeps) -> Self;
    pub fn backends(&self) -> &BackendRegistry;   // used by background loops
    pub fn store(&self) -> &PathwayStore;         // used by background loops

    /// Create a Pathway, returning only once it is `Ready` (or after a fail-closed error).
    pub async fn create(&self, owner: &CertIdentity, req: CreateReq) -> Result<Pathway>;

    /// Fetch a Pathway; non-owner/non-admin get a generic denial with no existence disclosure.
    pub async fn get(&self, caller: &CertIdentity, id: &str) -> Result<Pathway>;

    /// List Pathways visible to the caller (owner-scoped; admin sees all).
    pub async fn list(&self, caller: &CertIdentity) -> Result<Vec<Pathway>>;

    /// Every Pathway across all owners — for the admin console (caller does its own admin gate).
    pub async fn list_all(&self) -> Result<Vec<Pathway>>;

    /// Delete a Pathway: tear down then remove the record.
    pub async fn delete(&self, caller: &CertIdentity, id: &str) -> Result<()>;

    /// Admin teardown of any Pathway by id, reusing the system teardown path (caller gates admin).
    pub async fn admin_terminate(&self, id: &str) -> Result<()>;

    // Background maintenance, also public for direct driving + tests:
    pub async fn reap_once(&self) -> Result<()>;
    pub async fn enforce_locks_once(&self) -> Result<()>;
    pub async fn reconcile_once(&self) -> Result<()>;
    pub async fn maintain_once(&self) -> Result<()>;   // reap → enforce locks → reconcile
}
```

The RBAC checker is held as `Arc<dyn Checker>` so the orchestrator can be wired with the **shared
cluster `DynamicChecker`** — the same instance the auth service holds — letting runtime role edits
made through the admin console take effect on Pathway authorization decisions live, with no restart
(specs/admin-console-completion R11). The static `RoleChecker` still satisfies `dyn Checker` for tests
and simple deployments.

The optional `config: Option<Arc<pw_config::ConfigHandle>>` makes the Pathways resource limits
runtime-mutable: when present, per-create limit checks read the *current* Pathways config from the
live snapshot; when `None`, the static `policy` built at construction is used (unchanged behavior).

### The background Service (`src/service.rs`)
```rust
pub struct PathwaysSvc { /* orch: Arc<Orchestrator>, interval: Duration */ }

impl PathwaysSvc {
    pub fn new(orch: Arc<Orchestrator>) -> Self;                       // default 1s cadence
    pub fn with_interval(orch: Arc<Orchestrator>, interval: Duration) -> Self;
}

#[async_trait]
impl pw_supervisor::Service for PathwaysSvc {
    fn name(&self) -> &str;                                            // "pathways"
    async fn run(&self, shutdown: CancellationToken) -> Result<()>;
}
```
`run` does one `reconcile_once` on startup (logging, not failing, on error), then loops
`select!`-ing between `shutdown.cancelled()` (clean return) and a `sleep(interval)` tick that calls
`maintain_once` (a maintenance-pass error is logged via `tracing::warn!`, never fatal). This is the
Pathway analogue of `services/app`'s `monitor_lock` reaper — except lock enforcement here is
poll-based within the maintenance interval rather than an event watcher per session.

### The resource policy (`src/policy.rs`)
```rust
pub struct PathwayPolicy { /* role_limits: BTreeMap<String, RoleLimits>, max_total: Option<u32> */ }

impl PathwayPolicy {
    pub fn from_config(cfg: &pw_config::PathwaysConfig) -> Result<Self>;
    pub fn max_total(&self) -> Option<u32>;                 // cluster-wide live cap; None = unlimited
    pub fn effective(&self, roles: &[String]) -> EffectiveLimits;   // most-permissive union
}

pub struct EffectiveLimits {
    pub allowed_backends: Option<HashSet<String>>,   // None = any registered backend
    pub max_vcpus: Option<u32>,                      // None = unlimited
    pub max_mem_mib: Option<u32>,
    pub max_disk_mib: Option<u32>,
    pub max_per_owner: Option<u32>,                  // max concurrently-live for the owner
    pub allowed_egress: Option<HashSet<EgressMode>>, // None = any
    pub delegatable: HashSet<String>,                // roles this caller may delegate
}

impl EffectiveLimits {
    pub fn check_spec(&self, spec: &PathwaySpec) -> Result<()>;   // first violation → BadParameter
}
```
There is no `PathwayLimits` type by that name; per-role config is `pw_config::PathwayLimitsConfig`
parsed into a private `RoleLimits`, and the resolved per-caller view is `EffectiveLimits`.

### The Delegator (`src/delegate.rs`)
The `Delegator` trait itself lives in `pw_pathways`; this crate supplies the in-process
implementation `CaDelegator`:

```rust
pub const DEFAULT_MAX_DELEGATED_TTL: Duration = Duration::from_secs(24 * 3600);  // 24h

pub struct CaDelegator { /* ca: Arc<dyn Issuer>, locks: Arc<dyn LockStore>, cluster, max_ttl */ }

impl CaDelegator {
    pub fn new(ca: Arc<dyn Issuer>, locks: Arc<dyn LockStore>, cluster: impl Into<String>) -> Self;
    pub fn with_max_ttl(ca, locks, cluster, max_ttl: Duration) -> Self;
}

#[async_trait]
impl pw_pathways::Delegator for CaDelegator {
    async fn delegate(&self, owner: &CertIdentity, roles: Vec<String>,
                      pathway_id: &str, ttl: Duration) -> Result<DelegatedCreds>;
}
```

### The readiness probe (`src/readiness.rs`)
```rust
#[async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// Resolve once a tunnel is registered under `tunnel_key`, or error by `deadline`.
    async fn await_ready(&self, tunnel_key: &str, deadline: Instant) -> Result<()>;
}

pub struct PoolReadiness { /* pool: Arc<RelayPool>, poll_interval (100ms) */ }
impl PoolReadiness { pub fn new(pool: Arc<RelayPool>) -> Self; }

pub struct ImmediateReadiness;   // resolves immediately (stub/test)
pub struct NeverReady;           // sleeps to the deadline then errors Unavailable (forces timeout)
```

### The persisted record + store (`src/record.rs`)
```rust
pub const PATHWAY_PREFIX: &str = "/pathways/";
pub const OWNER_LABEL: &str = "owner";   // crate-internal

pub struct Pathway {
    pub id: String,
    pub owner: String,
    pub backend: String,
    pub host_id: Option<String>,
    pub status: ComputeStatus,
    pub handle: Option<VmHandle>,
    pub spec_digest: String,
    pub connect: Option<ConnectInfo>,
    pub labels: BTreeMap<String, String>,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

impl Pathway {
    pub fn key(&self) -> String;          // "/pathways/<id>"
    pub fn rbac_labels(&self) -> Labels;  // labels + always an "owner" entry
    pub fn tunnel_key(&self) -> String;   // "pathway/<id>"
}

pub struct PathwayStore { /* backend: Arc<dyn Backend> */ }
impl PathwayStore {
    pub fn new(backend: Arc<dyn Backend>) -> Self;
    pub async fn put(&self, p: &Pathway) -> Result<()>;
    pub async fn get(&self, id: &str) -> Result<Pathway>;
    pub async fn delete(&self, id: &str) -> Result<()>;
    pub async fn list(&self) -> Result<Vec<Pathway>>;
    pub async fn list_owned(&self, owner: &str) -> Result<Vec<Pathway>>;
    pub async fn count_owner_live(&self, owner: &str) -> Result<usize>;
    pub async fn count_live(&self) -> Result<usize>;
}
```
Records live at `/pathways/<id>` **with no backend TTL** — the reaper deletes them only after
teardown completes, so `expires_at` (the reclamation time) is decoupled from record deletion.
`list` range-scans the `/pathways/` prefix via a `prefix_range` helper (the prefix's last byte
incremented gives the half-open end). The `tunnel_key()` helper (`pathway/<id>`) is the canonical
key the orchestrator stamps into `ConnectInfo` and passes to the readiness probe.

## Architecture & Implementation

### Create lifecycle (`Orchestrator::create`)
`create` returns only once the Pathway is `Ready`, or after a fail-closed error. The steps run in a
deliberate order so that every authorization/policy/quota check happens **before any side effect**,
and any failure after provisioning tears the runtime down:

0. **Backend defaulting.** If `spec.backend` is empty, fill it from `default_backend`; absent both,
   `BadParameter`.
1. **Authorize (deny-by-default, owner-scoped).** Build create-time labels = `spec.labels` plus
   `owner = <caller username>`, then `rbac.check_access(rbac_identity(owner), Pathway, Create,
   labels)`. `rbac_identity` injects a synthetic `username` trait so selectors like
   `owner: {{internal.username}}` resolve against the caller's cert subject CN. On denial, emit
   `PATHWAY_DENIED` (detail `rbac`) and return.
2. **Lock check.** A locked owner cannot create → emit `PATHWAY_DENIED` (`locked`).
3. **Policy limits.** `live_policy().effective(owner.roles).check_spec(&spec)` enforces backend
   allow-set, vcpu/mem/disk ceilings, and egress-mode allow-set → emit `PATHWAY_DENIED` (`policy`) on
   violation. `live_policy()` reads the **current** Pathways limits from the wired `ConfigHandle`
   snapshot (rebuilding a `PathwayPolicy::from_config` per decision) when one is present, so an admin's
   runtime limit change applies to the very next create without a restart; absent a handle it returns
   the static `policy` built at construction. The cluster-wide `max_total` quota in step 4 reads from
   the same live policy.
4. **Quota.** Per-owner: if `limits.max_per_owner` is set and `count_owner_live >= max`, deny
   (`AccessDenied`, detail `owner_quota`). Cluster-wide: if `policy.max_total()` is set and
   `count_live >= max`, deny (`Unavailable`, detail `cluster_quota`).
5. **Capability validation.** Resolve the backend from the registry (`PATHWAY_DENIED` /
   `unknown_backend` if missing), then `spec.validate_against(be.capabilities())` (`capability`).
6. **Delegation check.** Each requested role must be in `owner.roles ∩ limits.delegatable`; otherwise
   `AccessDenied` (`delegation`). This is the orchestrator-side pre-constraint; `CaDelegator` repeats
   the subset check as defense in depth.
7. **Mint the delegated identity.** Generate a UUID `id`, compute `ttl = max(spec.ttl_secs, 1)`, call
   `delegator.delegate(owner, roles, id, ttl)`, and stash the returned cert/key/CA PEM into
   `spec.identity = InjectedIdentity { …, proxy_addr, proxy_sni, pathway_id }`. No static secrets ever
   reach the runtime.
8. **Persist Pending.** Build the `Pathway` record (status `Pending`, `spec_digest`, `expires_at =
   now + ttl`) and `store.put`; emit `PATHWAY_CREATED` (`pending`).
9. **Provision.** `set_status(Provisioning)`, then `be.provision(&spec)`. On error → `fail(...,
   "provision")`. On success, record the `handle`; remote backends encode the chosen host as
   `host_id::inner`, so `host_id` is parsed from `handle.0.split_once("::")`. Persist again.
10. **Start + composed readiness.** `start_and_wait`: `be.start(handle)`, then `be.wait_ready(handle,
    deadline)` (boot/process liveness), then `readiness.await_ready(tunnel_key, deadline)` (the in-VM
    agent registering its reverse tunnel). Either failing → `fail(..., "readiness")`.
11. **Ready.** Set `connect = ConnectInfo { tunnel_key: record.tunnel_key() }` — the canonical tunnel
    key is **orchestrator-determined** (`pathway/<id>`, what the in-VM agent registers under and the
    proxy routes to), not whatever the backend reports. `set_status(Ready)`, emit `PATHWAY_READY`.

**Composed-readiness model.** `wait_ready` on the backend proves the runtime booted; it does **not**
prove a client can reach it. The orchestrator therefore *also* awaits tunnel registration through the
pluggable `ReadinessProbe` so a caller never receives a `Ready` Pathway it cannot connect to.
`PoolReadiness` polls the proxy's `RelayPool::contains(tunnel_key)` every 100ms until the deadline
(`Unavailable` on timeout); `ImmediateReadiness` resolves at once (no real agent, for tests);
`NeverReady` sleeps to the deadline and errors (drives the timeout/fail path in tests).

**Fail-closed teardown.** `fail` is best-effort: if a handle exists it calls `be.destroy(&handle)`
(ignoring the result), then `set_status(Failed)` and emits `PATHWAY_FAILED`. The record is **kept** in
`Failed` (not deleted, not silently succeeded) so the reaper can later reclaim it and operators can
see the failure.

### State transitions
`set_status` is the only mutator: a no-op (same status) is allowed; otherwise the transition must pass
`pw_pathways::can_transition(from, to)` or it is an `internal` error. This guards the persisted state
machine against illegal jumps.

### get / list (read-side, no existence disclosure)
`get` fetches the record; if missing, an **admin** gets a real `NotFound` but a non-admin gets a
generic `AccessDenied("pathway not found")` — same response as an existing-but-unauthorized record, so
non-owners cannot probe for existence. If found, `authorize_action(caller, p, Read)` runs (admin
bypass, else `rbac.check_access` against the record's labels); a failure maps to the same generic
denial. `list` returns all records for an admin, else only those whose `owner` matches the caller.

`list_all` (specs/admin-web-ui R5.2) returns **every** Pathway across all owners with no caller
identity and no per-owner filter — it exists for the admin console, which performs its own `admin`-role
gate before calling. It is a thin pass-through to `store.list()` (the same scan `list` uses for an
admin), kept as a distinct method so the console need not synthesize a cert identity.

### delete (caller-initiated teardown)
`delete` loads the record (missing → generic `AccessDenied`), authorizes `Delete` (mapping denial to
the same generic message), resolves the backend, `set_status(Terminating)`, and — if a handle exists —
`be.destroy(&handle)`. On teardown failure it marks the record `Failed`, emits `PATHWAY_FAILED`
(`teardown`), and returns the error, **keeping the record** so it is retried. On success it calls
`delete_record(id)` and emits `PATHWAY_TERMINATED` (`deleted`).

`delete_record` treats `Err(Error::NotFound)` as success: a concurrent reaper or lock loop may have
already removed the record, and that race is not an error. The same helper is used by both `delete`
and the system-initiated `teardown` path.

### Background loops
`teardown` is the system-initiated (caller-less) counterpart of `delete`: same `Terminating` →
`destroy` → `delete_record` flow, but on `destroy` failure it leaves the record `Failed` so the
**next** maintenance pass retries.

`admin_terminate(id)` (specs/admin-web-ui R5.4) is the admin console's teardown entry point: it loads
the record by id (a missing id surfaces the store's `NotFound`) and runs the same `teardown` path with
reason `admin`, emitting `pathway.terminated` on success and keeping the record `Failed` on destroy
failure. It carries no caller identity and does no RBAC of its own — the admin console gates on the
`admin` role before calling — so it deliberately reuses the system teardown rather than the
owner-scoped `delete`.

- **Reaper (`reap_once`).** Walks all records: a `Ready` Pathway whose `expires_at` is in the past is
  torn down (`expired`); any `Failed` record is reclaimed (`reclaim_failed`).
- **Lock enforcement (`enforce_locks_once`).** Walks `Ready` records; if `locks.check(owner)` returns
  specifically `Error::AccessDenied` (an *active* lock), tears the Pathway down (`lock`). A transient
  lock-store outage returns a different error variant and is deliberately **not** treated as a lock —
  a storage blip must not destroy live runtimes.
- **Reconcile (`reconcile_once`).** Walks `Ready` records with a handle; if the backend's
  `status(&handle)` reports `Failed` (or the handle is unknown/gone), tears the orphan down
  (`reconcile_orphan`). This recovers from a control-plane restart that lost track of a runtime.

`maintain_once` runs reap → enforce locks → reconcile in order; `PathwaysSvc::run` runs reconcile once
on startup then `maintain_once` each interval.

### Policy resolution (most-permissive union)
`effective(roles)` starts from a fully-restrictive baseline (`restrictive()`: no backend, all
ceilings 0, no egress mode, no delegatable roles) and widens it per contributing role. Optional
allow-sets and ceilings follow "`None` (any/unlimited) wins": if any role leaves a dimension
unrestricted, the union is unrestricted; otherwise sets are unioned and ceilings take the max.
A caller holding no limit-granting role keeps the baseline (no backend allowed) — so an operator must
explicitly enable Pathways for a role. In config, `0` means "unset/unlimited" for a numeric dimension
and an empty list means "no restriction" for an allow-set (`opt_u32` / `opt_set`).

### Delegation (`CaDelegator::delegate`)
Because the orchestrator runs in the same process as the auth service, `CaDelegator` mints directly
through the CA `Issuer` rather than self-calling the HTTP `issue/tls/delegated` route — building the
same `TlsCertReq` with the same guarantees: **non-renewable**, **no `bot_name`**, bound to the Pathway
via `route_to_app = pathway/<id>`. It enforces (defense in depth):
1. `roles ⊆ owner.roles` — never exceed the owner (`AccessDenied`).
2. **Control-plane denylist** — no role in `DENIED_DELEGATED_ROLES` (`admin`, `bot`,
   `pathways-orchestrator`, `proxy`) may be delegated, *even if the owner holds it*, so a Pathway can
   never escalate to control-plane authority.
3. Owner not locked (`locks.check`, fail-closed).
4. **TTL clamp** — `ttl = ttl.min(self.max_ttl)` (default `DEFAULT_MAX_DELEGATED_TTL` = 24h), so a
   long-TTL Pathway cannot mint a long-lived non-renewable cert.
It then issues the TLS pair and packages it with the active TLS CA cert as `DelegatedCreds`.

## Data / Control Flow

The create flow (authorize-then-act, fail-closed after the first side effect):

```mermaid
flowchart TD
    A[create owner, req] --> B{RBAC Create allowed?}
    B -- no --> Dx[emit PATHWAY_DENIED rbac] --> X[AccessDenied]
    B -- yes --> C{owner locked?}
    C -- yes --> X
    C -- no --> D{policy.check_spec ok?}
    D -- no --> X2[BadParameter]
    D -- yes --> E{quota ok?}
    E -- no --> X3[denied owner/cluster quota]
    E -- yes --> F{backend known + capability ok?}
    F -- no --> X4[denied unknown_backend/capability]
    F -- yes --> G{roles ⊆ owner ∩ delegatable?}
    G -- no --> X5[AccessDenied delegation]
    G -- yes --> H[delegate identity → InjectedIdentity]
    H --> I[persist Pending + PATHWAY_CREATED]
    I --> J[set Provisioning → be.provision]
    J -- err --> FAIL[destroy + Failed + PATHWAY_FAILED]
    J -- ok --> K[record handle/host_id → start_and_wait]
    K -- err --> FAIL
    K -- ok --> L[connect=tunnel_key → set Ready → PATHWAY_READY]
```

State machine (validated by `can_transition`; the reaper/locks/reconcile drive the right-hand exits):

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Provisioning
    Provisioning --> Ready
    Provisioning --> Failed: provision/readiness error
    Ready --> Terminating: delete / expiry / lock / orphan
    Terminating --> Terminated
    Terminating --> Failed: destroy error (kept for retry)
    Ready --> Failed: (teardown/reconcile)
    Failed --> Terminating: reaper reclaim
    Terminated --> [*]
```

## Key Design Decisions & Rationale
- **Resource limits in orchestrator policy; ownership/authorization in RBAC.** RBAC (`pw-rbac`)
  governs *who* may act on Pathways and owner scoping; the per-role `PathwayPolicy` governs *resource
  ceilings, allowed backends, egress modes, and delegatable roles*. Keeping these separate means
  operators tune capacity without touching authorization rules, and a caller with create rights still
  cannot exceed resource policy.
- **Most-permissive union with a restrictive baseline.** Limits widen across a caller's roles, but a
  caller with no limit-granting role gets nothing — Pathways are opt-in per role, fail-closed.
- **`Arc<dyn Checker>` for a shared, live checker.** The orchestrator holds the RBAC checker as a
  trait object so it can be wired with the cluster's shared `DynamicChecker` (the same instance the
  auth service uses); a console role edit then affects Pathway decisions live, with no restart. A
  static `RoleChecker` still satisfies `dyn Checker` for tests and simple deployments.
- **Runtime-mutable limits via an optional `ConfigHandle`.** When a live `config` handle is wired,
  `live_policy()` rebuilds the effective `PathwayPolicy` from the current config snapshot on each
  create, so an admin can raise/lower Pathways limits at runtime without a restart; with no handle the
  static construction-time policy is used, preserving existing behavior.
- **Admin console surfaces reuse existing paths.** `list_all` is the unfiltered counterpart of `list`
  and `admin_terminate` reuses the system `teardown`, so the admin console gains cross-owner read and
  teardown without a parallel code path — the console owns the `admin`-role gate, the orchestrator owns
  the mechanics.
- **Delegated identity, no static secrets.** Each Pathway is bound to a freshly minted, non-renewable,
  bot-name-less, route-scoped cert; nothing static is injected, so a captured runtime yields only a
  short-lived owner-subset identity.
- **Control-plane denylist + TTL clamp in `delegate()`.** `DENIED_DELEGATED_ROLES`
  (`admin`/`bot`/`pathways-orchestrator`/`proxy`) can never be delegated even if owned, and
  `ttl.min(max_ttl)` clamps to `DEFAULT_MAX_DELEGATED_TTL` (24h) — bounding both privilege and lifetime
  of a Pathway identity independently of the requested Pathway TTL.
- **Composed readiness.** Backend `wait_ready` is boot liveness; the orchestrator additionally awaits
  tunnel registration via `ReadinessProbe`, so `Ready` always means *reachable*, never just *booted*.
- **Orchestrator-determined tunnel key.** `connect.tunnel_key` is `pathway/<id>` from `tunnel_key()`,
  the value the in-VM agent registers and the proxy routes to — the control plane, not the backend,
  owns the routing identity.
- **Fail-closed teardown, records kept on failure.** Any post-provision error destroys the runtime and
  marks the record `Failed` (kept, not deleted) so reclamation is guaranteed and visible.
- **`delete_record` is NotFound-tolerant.** Concurrent reaper/lock/reconcile passes racing the caller's
  delete are a success, not an error — the same helper serves caller-delete and system-teardown.
- **No existence disclosure on reads.** Non-owner/non-admin reads of any id (missing or unauthorized)
  return one generic `AccessDenied`, preventing existence probing.
- **Locks tear down live runtimes; storage blips do not.** Lock enforcement reacts only to an explicit
  `AccessDenied` from the lock store, so a transient outage never destroys live Pathways.
- **Poll-based maintenance under the supervisor.** A single periodic `maintain_once` (default 1s) plus
  a startup reconcile mirrors `services/app`'s lock-reaper pattern with one simple, debuggable loop.

## Dependencies
Internal pw-* crates: `pw-pathways` (the `VmBackend`/`Delegator` traits, `PathwaySpec`,
`Capabilities`, `ComputeStatus` + `can_transition`, `BackendRegistry`, `InjectedIdentity`,
`ConnectInfo`, `VmHandle`, `MockBackend`), `pw-errs` (`Error`/`Result`), `pw-backend` (`Backend`,
`Item` — record persistence), `pw-rbac` (`Checker` — held as `Arc<dyn Checker>` for the shared
cluster checker — plus `Action`, `ResourceKind`, `Labels`; `RoleChecker` is one concrete impl),
`pw-identity` (`CertIdentity`, `Identity`, `RouteToApp`), `pw-locks` (`LockStore`), `pw-audit`
(`Log`, `AuditEvent`, `events`), `pw-ca` (`Issuer`, `TlsCertReq`, `CaType` — used by `CaDelegator`),
`pw-tunnel` (`RelayPool` — used by `PoolReadiness`), `pw-config` (`PathwaysConfig`,
`PathwayLimitsConfig`, and `ConfigHandle` for the optional live-snapshot limit reads),
`pw-supervisor` (the `Service` trait).
External: `tokio` / `tokio-util` (`CancellationToken`, timers), `async-trait`, `serde` /
`serde_json` (record + request encoding, spec digest), `uuid` (Pathway ids), `tracing`
(maintenance-loop logging).
Dev: `pw-ca` (`CertAuthority`, `Encryptor`), `pw-backend` (`MemoryBackend`), `pw-locks`
(`BackendLockStore`), `pw-audit` (`BufferLog`), `pw-pathways` (`MockBackend`/`MockControls`).

## Testing
Unit tests are colocated in each module; full lifecycle integration tests live in
`src/orchestrator_tests.rs` (declared `#[cfg(test)]` in `lib.rs`). They build an `Orchestrator` over
in-memory pieces — `MemoryBackend`, `CertAuthority`, `BackendLockStore`, `BufferLog`, a real
`RoleChecker` (wired as `Arc<dyn Checker>`) with an owner-scoped `pathway-user` role, `CaDelegator`,
and a `MockBackend` driven by `MockControls` — with a 200ms readiness timeout and `config: None` (the
static policy path), and exercise:

- **Happy path** (`create_reaches_ready_then_get_list_delete`) — create reaches `Ready` with a handle
  and `connect.tunnel_key == pathway/<id>`; owner-scoped `get`/`list` see it; `delete` tears down and
  removes the record.
- **RBAC denial** — a caller without the `pathway-user` role gets `AccessDenied`.
- **Policy rejection** — an unpermitted backend (`firecracker`) is rejected with `BadParameter` before
  any side effect.
- **Capability rejection** — a spec the Mock backend can't satisfy (`NetworkMode::Vsock`) →
  `BadParameter`.
- **Fail-closed paths** — `MockControls { fail_provision }` leaves exactly one record in `Failed`
  (not deleted); `NeverReady` drives the readiness timeout to `Unavailable` + `Failed`.
- **Quota** — `max_per_owner = 2`; the third create is denied (`AccessDenied`).
- **Lock on create** — a locked owner cannot create.
- **Read privacy** — a non-owner `get` (and a genuinely missing id for a non-admin) both yield generic
  `AccessDenied`; an admin lists all and can delete another owner's Pathway.
- **Background loops** — the reaper reclaims an expired `Ready` and a `Failed` record;
  `enforce_locks_once` tears down a live Pathway once its owner is locked; `reconcile_once` reclaims a
  record whose handle the backend reports as gone (`Failed`).

`policy.rs`, `delegate.rs`, and `record.rs` carry their own unit tests: policy union/baseline/ceiling
semantics and `max_total` parsing; delegation minting an owner-scoped non-renewable route-bound cert,
rejecting roles the owner lacks, refusing the privileged denylist roles even if owned, clamping TTL to
the max, and refusing a locked owner; and store roundtrip, owner scoping, live counts, prefix
bracketing, and `tunnel_key`/`rbac_labels`.

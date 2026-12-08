---
schema_version: 1
id: OKF-Y9X8NDQN0XK3
type: design
---

# Design Document — Pathways

## Context

Pathways adds an **ephemeral-compute orchestrator** to pathwarden: a control-plane component that
provisions short-lived, single-owner, network-isolated runtimes (microVMs / sandboxes), binds each to
a **delegated, secret-less identity**, makes it reachable **only through the existing reverse-tunnel +
single-port proxy**, controls its egress, audits it, and reliably reclaims it.

The defining engineering goal is a **backend-agnostic core** with a thin **`VmBackend` trait** that
each VM system implements. The same orchestration logic (lifecycle state machine, persistence,
identity binding, RBAC, quotas, audit, teardown, reconcile) runs unchanged regardless of backend.
Three backends ship in the Must tier: **Mock** (fully in-process, for CI — no hypervisor, no
privileges), **Firecracker** (REST-over-Unix-socket; the reference real backend, runs on the local
host), and **Remote** (forwards the same trait over the network to a separately-deployable **Pathways
host agent** that drives a local backend — Firecracker/Mock — on its own box: a test machine, a
customer fleet, or an AWS EC2 bare-metal instance; the host agent dials *out* to the proxy exactly like
a relay — "reach in by reaching out"). Cloud Hypervisor, QEMU, and Kata are Should-tier adapters
behind the identical trait.

The design **reuses pathwarden's existing machinery wherever possible** and adds no new trust
mechanisms: identity = the bot→impersonate delegation chain (`pw-ca`/`services/auth`); access = the
reverse tunnel + proxy bridge (`pw-tunnel`/`services/proxy`); egress credential injection = the app
path (`services/app`); revocation = the lock-watch/cancel mechanism (`services/app/session.rs`);
persistence = the `Backend` trait (`pw-backend`); authorization = `pw-rbac`; audit = `pw-audit`.

## User Need

Developers and agent operators need to create, inspect, and delete ephemeral, isolated compute
runtimes on demand through pathwarden's existing control plane, so that they can run isolated workloads
without standing up new trust, networking, or secrets infrastructure. Security and compliance owners
need those runtimes to carry only a short-lived **delegated identity** and hold **no static secrets**;
to be reachable solely through the existing reverse tunnel and single-port proxy (no inbound ports on
the runtime); to have **policy-controlled egress** routed through pathwarden's app tunnels with
credentials injected proxy-side; and to be **fully audited** and **automatically torn down** on expiry,
explicit delete, or a lock — so that ephemeral compute never outlives its purpose, leaks durable
credentials, or makes uncontrolled outbound connections.

## Design

### Architecture

**Component topology:**

```mermaid
flowchart TB
    user["pathward CLI / admin / agent"]
    subgraph CP["pathward-server (control plane)"]
        proxy["Proxy ingress :443\n(ALPN, LazyConfigAcceptor)"]
        auth["Auth API\n+ Pathways routes"]
        orch["Pathways Orchestrator\n(lifecycle, RBAC, quota,\nreaper, reconcile, audit)"]
        pool["RelayPool\n(relays + pathway tunnels)"]
        hostreg["Host-agent registry\n(live control tunnels)"]
    end
    subgraph HOST["Pathways host agent (separate box / EC2 .metal)"]
        ha["host agent\n(serves remote protocol)"]
        fc["local VmBackend\n(Firecracker / Mock)"]
        subgraph VM["microVM"]
            ivagent["in-VM access agent\n(SSH server + egress broker)"]
        end
    end

    user -->|":443 ALPN proxy-ssh / proxy-app"| proxy
    proxy -->|"bridge into tunnel channel"| pool
    user -->|":443 ALPN pathward-auth"| proxy --> auth --> orch
    orch -->|"select host + RPC over tunnel"| hostreg
    ha -->|"outbound mTLS tunnel (ALPN tunnel-tls)"| proxy
    hostreg -.->|"provision/destroy RPC"| ha
    ha --> fc --> VM
    ivagent -->|"outbound mTLS tunnel keyed by pathway/<id>"| proxy --> pool
    ivagent -->|"egress: app traffic via pathwarden app tunnels"| proxy
```

There are **three kinds of reverse tunnel** over the existing `pathward-tunnel-tls` mTLS ALPN,
disambiguated by the registering certificate:

1. **Relay** (existing) — app/ssh/kube relays; registered into `RelayPool` keyed by cert CN.
2. **Pathway tunnel** (new) — an in-VM access agent; registered into `RelayPool` keyed by
   `pathway/<id>` so the proxy can bridge a user to a *specific* Pathway.
3. **Host-agent control tunnel** (new) — a host agent; its client `Handle` is handed to the
   **host-agent registry** so the orchestrator can RPC provisioning commands into it.

**New crates / services / binaries:**

| Kind | Name | Path | Role |
|---|---|---|---|
| crate | `pw-pathways` | `crates/pathways` | Core: `VmBackend` trait, `PathwaySpec`, `Capabilities`, `ComputeStatus` state machine, `MockBackend`, conformance suite, `Pathway` record, `BackendRegistry`. Dependency-light. |
| crate | `pw-pathways-firecracker` | `crates/pathways-firecracker` | Firecracker REST-over-socket backend. |
| crate | `pw-pathways-remote` | `crates/pathways-remote` | Remote protocol (`HostCommand`/`HostReply`), `RemoteBackend` (control side), `HostAgentServer` (host side). |
| crate | `pw-pathways-cloud-hypervisor` | `crates/pathways-cloud-hypervisor` | **Should.** CH REST-over-socket. |
| crate | `pw-pathways-qemu` | `crates/pathways-qemu` | **Should.** QEMU via QMP. |
| crate | `pw-pathways-kata` | `crates/pathways-kata` | **Should.** Kata shim/OCI. |
| service | `pw-pathways-svc` | `services/pathways` | The `Orchestrator` + background `Service` (reaper, reconcile, lock-watch, host-agent acceptance). |
| bin | `pathways-host` | `bins/pathways-host` | Deployable host agent (joins like a relay, serves remote protocol). |
| bin | `pathway-agent` | `bins/pathway-agent` | In-VM access agent baked into the guest image (SSH server + egress broker). |

`bins/pathward` gains `pathway create|list|get|delete|ssh`; `bins/pathwardctl` gains admin
`pathway list|delete` (any owner).

### Components and interfaces

**The Orchestrator (`services/pathways`)** is the backend-agnostic orchestration core, mirroring the
construction style of `AuthState`:

```rust
pub struct Orchestrator {
    backends: BackendRegistry,              // name -> Arc<dyn VmBackend>
    store: Arc<dyn Backend>,                // pw-backend; keyspace /pathways/<id>
    rbac: Arc<dyn Checker>,                 // pw-rbac
    locks: Arc<dyn LockStore>,              // pw-locks
    audit: Arc<dyn Log>,                    // pw-audit
    registry: Arc<dyn Registry>,            // pw-inventory; host-agent presence
    delegator: Arc<dyn Delegator>,          // mints delegated identities
    pool: Arc<RelayPool>,                   // pw-tunnel; readiness + pathway routing
    hosts: Arc<HostRegistry>,               // live host-agent control tunnels
    policy: PathwayPolicy,                  // role -> limits (from config)
    cluster: String,
    readiness_timeout: Duration,
}

impl Orchestrator {
    pub async fn create(&self, owner: &CertIdentity, req: CreateReq) -> Result<Pathway>;
    pub async fn get(&self, caller: &CertIdentity, id: &str) -> Result<Pathway>;
    pub async fn list(&self, caller: &CertIdentity) -> Result<Vec<Pathway>>;
    pub async fn delete(&self, caller: &CertIdentity, id: &str) -> Result<()>;
}
```

**`create` flow:** authorize via `rbac.check_access` (owner-scoped labels) → resolve effective
`PathwayLimits` from policy and reject specs that exceed them (backend allow-list, max
vcpu/mem/disk, image source, egress mode) → enforce per-owner/cluster quota (range-scan
`/pathways/`) → validate the spec against the backend's `Capabilities`
(`spec.validate_against(&be.capabilities())`) *before* any side effect → mint a delegated identity
via `delegator.delegate(owner, delegated_roles, pathway_id, ttl)` scoped to
`delegated_roles = req.roles ∩ owner.roles ∩ limits.delegatable` → persist `Pending` at
`/pathways/<id>` → select a host for remote backends (`hosts.select`) or fail `Unavailable` →
`be.provision` → `Provisioning` (on error: best-effort `destroy`, `Failed`, audit
`pathway.failed`) → `be.start` then await **both** `be.wait_ready` *and* tunnel registration
(`pathway/<id>` present in `pool`), bounded by `readiness_timeout` (timeout → `Failed` + teardown +
deadline error) → `Ready`, persist `ConnectInfo`, audit `pathway.ready`.

**`delete`** — authorize (owner or admin), set `Terminating`, `be.destroy(handle)`; on success delete
the record and audit `pathway.terminated`; on failure retry with backoff, keep the record, surface
`Failed`.

**Background `PathwaysSvc` (`impl Service`)** runs three loops under the supervisor
(`CancellationToken`), mirroring `monitor_lock` and the inventory sweep:

- **Reaper** — periodically scan `/pathways/`; anything past `expires`, or `Failed` and reclaimable,
  is torn down then deleted.
- **Lock watch** — `locks.watch` over owners of live Pathways; on a `Put` for an owner, teardown all
  that owner's live Pathways, reusing the `services/app/session.rs::monitor_lock` pattern.
- **Reconcile** — on startup and periodically, call `be.status(handle)` for each persisted Pathway;
  no live runtime → `Failed`/teardown (host agents likewise reclaim orphaned VMs whose records are
  gone).

`PathwayPolicy` is a config-sourced `BTreeMap<String /*role*/, PathwayLimits>` (mirrors
`AuthState.group_role_bindings`); effective limits are the most-permissive union across the caller's
roles. RBAC governs *who may act on Pathways and ownership*; orchestrator policy governs *resource
ceilings/backends/egress* — numeric resource limits don't fit `pw-rbac`'s allow/deny `Rule` shape.

**Core abstraction (`pw-pathways`):**

```rust
#[async_trait]
pub trait VmBackend: Send + Sync {
    fn name(&self) -> &str;
    fn capabilities(&self) -> Capabilities;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    async fn start(&self, handle: &VmHandle) -> Result<()>;
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
}
```

`VmHandle(pub String)` is opaque and **serializable** so the orchestrator persists it and reconciles
after a restart. `Capabilities` declares supported `image_kinds`, `network_modes`, resource ceilings,
`supports_restricted_egress`, `supports_snapshot`. `spec.validate_against(&caps) -> Result<()>` is the
single capability gate. A `BackendRegistry { map: HashMap<String, Arc<dyn VmBackend>> }` resolves by
name; unknown name → error. The crate is dependency-light (`pw-errs`, `pw-identity`, `serde`,
`async-trait`, `tokio`), the same role `pw-backend` plays for storage adapters. The boot-vs-reachable
split is deliberate: `wait_ready` covers process/boot liveness only; the *orchestrator* additionally
awaits tunnel registration before `Ready`, honoring "never report an address you can't connect to"
without coupling backends to the proxy's `RelayPool`.

**Mock backend (`pw-pathways::mock`)** — in-process, like `MemoryBackend` inside `pw-backend`.
Provision spins an in-memory task advancing `Pending→Provisioning→Ready`; `connect_info` yields an
in-memory duplex endpoint. A `MockControls { fail_provision, ready_delay, fail_destroy }` knob enables
deterministic fault injection. The mock passes `backendtest::run_conformance`.

**Firecracker backend (`pw-pathways-firecracker`)** — drives the Firecracker REST API over the
per-VM Unix socket: `provision` starts the `firecracker` process and issues `PUT /boot-source`,
`PUT /drives/rootfs`, `PUT /machine-config`, `PUT /network-interfaces/eth0` bound to the host
networking seam tap, injecting the delegated identity + agent config via config drive/MMDS/kernel boot
args; `start` issues `PUT /actions {action_type:"InstanceStart"}`; `wait_ready` polls process/socket
liveness; `status` reports `Failed` if the process/socket is unreachable; `destroy` stops the
instance and releases socket + tap idempotently; `capabilities` declares
`image_kinds:[KernelRootfs]`, `network_modes:[Tap]`, `supports_restricted_egress:true`.

**Remote backend + host registry (`pw-pathways-remote`)** — a length-prefixed framed RPC (reusing
pw-tunnel's `[u32 BE len][payload]` convention) over one SSH channel per call:

```rust
#[derive(Serialize, Deserialize)]
pub enum HostCommand {
    Capabilities,
    Provision(PathwaySpec),
    Start(VmHandle),
    WaitReady { handle: VmHandle, timeout_ms: u64 },
    ConnectInfo(VmHandle),
    Status(VmHandle),
    Destroy(VmHandle),
}
#[derive(Serialize, Deserialize)]
pub enum HostReply { Ok, Caps(Capabilities), Handle(VmHandle),
                     Info(ConnectInfo), Status(ComputeStatus), Err(String) }
```

The control-side `RemoteBackend` implements `VmBackend` by opening a channel on the host's client
`Handle`, writing the framed `HostCommand`, reading the framed `HostReply`, mapping `Err` to
`pw_errs::Error`; its `VmHandle` encodes `host_id::inner_handle`. A channel/host drop → `Unavailable`,
surfaced as `Failed` + reconcile. The host-side `HostAgentServer` runs
`pw_tunnel::serve_relay_with(stream, host_key, handler)` where `handler: HostRpcHandler { backend:
Arc<dyn VmBackend> }` dispatches each channel's framed command to its *local* backend. The
`HostRegistry` (in the orchestrator) holds `host_id -> Arc<Handle>` for live control tunnels plus each
host's advertised `Capabilities`/labels/capacity (mirrored into `pw-inventory` as
`Resource{kind:"pathways_host"}`); `select(backend, caps, labels)` chooses an eligible host or fails
closed. The host agent authenticates and registers exactly like a relay (join token + mTLS tunnel) and
must carry a `pathways-host` role to be accepted. This single mechanism yields all three deployment
targets — localhost, customer fleet, AWS EC2 `.metal` Firecracker — with **no control-plane code
change**.

**Tunnel & proxy changes** — additive, non-breaking to `pw-tunnel`:

```rust
#[async_trait]
pub trait ChannelHandler: Send + Sync {           // NEW: generic per-channel handler
    async fn handle(&self, stream: Box<dyn RwStream>) -> Result<()>;
}
pub async fn serve_relay_with<R>(stream: R, host_key: PrivateKey,
                                 handler: Arc<dyn ChannelHandler>) -> Result<()>;
impl RelayPool {
    pub async fn open_raw(&self, relay_id: &str) -> Result<Channel<Msg>>; // NEW: no cert header
}
```

`serve_relay(stream, host_key, RelayConfig{verifier,bridge})` becomes a thin wrapper around
`serve_relay_with` using a `CertRoutedHandler`; existing relays/tests are unaffected. The three
`ChannelHandler` consumers are `CertRoutedHandler` (existing relay behavior), `HostRpcHandler`
(framed provisioning RPC), and the in-VM agent's handler (hands the raw stream to
`pw_ssh::server::serve_ssh`). `services/proxy` changes: on tunnel dispatch, after `connect_proxy`,
inspect the verified peer cert — a `pathways-host` role registers into `HostRegistry`; a CN/route of
`pathway/<id>` registers into `pool`; otherwise existing relay registration. On user access
(`route_relay`, ALPN `proxy-ssh`/`proxy-app`), the routing key derives from the user cert's
`route_to_app.name`; a Pathway target selects `pool` key `pathway/<id>` (SSH uses `open_raw`, app
keeps the cert-header `open` path); no pathway tunnel → `Unavailable`. Existing single-relay behavior
(`pool.any()`) is the fallback for a plain app.

**Host networking seam + egress** — networking is **backend-owned**: the Firecracker backend creates
a tap; CH/QEMU likewise; Kata uses CNI; Mock uses an in-memory pipe. Teardown releases devices
idempotently; setup failure fails closed with teardown. The guest is granted only reach to the proxy
`:443` for its control tunnel and policy-gated egress. Egress is enforced by the in-VM agent's
**transparent interceptor** — a userspace **TUN device** (the BEAMS `vnet_service` pattern) capturing
*all* of the guest's outbound traffic with **no guest reconfiguration**:

```rust
pub struct EgressInterceptor {        // runs inside the guest, in pathway-agent
    tun: TunDevice,                   // owns the guest default route
    policy: EgressPolicy,
    resolver: AppResolver,            // FQDN -> pathwarden app, via the control tunnel
    proxy: ProxyClient,               // dials internal apps over a pathwarden app tunnel
}
```

The agent injects itself as the guest DNS resolver and answers queries from a stub server: internal
pathwarden app names resolve to interceptor-local addresses it owns on the TUN; external names resolve
upstream in `Unrestricted` mode, or only if allow-listed in `Restricted` mode. TCP/UDP flows are
terminated off the TUN by a userspace TCP/IP stack (e.g. `smoltcp`), then classified: internal-app
destinations are dialed through a pathwarden **app tunnel** with credentials injected proxy-side
(reusing the connector impersonate→app chain and `services/app`'s JWT injection); allow-listed
external destinations are forwarded (NAT) to the host; anything else is **dropped** (fail-closed),
audited. A backend lacking the interceptor's networking primitive (TUN/tap or vsock) declares
`supports_restricted_egress:false`, and the orchestrator rejects `Restricted` creates on it. The Mock
backend models the interceptor with an in-memory packet source so the policy logic
(resolve→classify→permit/deny) is unit-testable without a real TUN.

**Delegated identity, no static secrets** — a `Delegator` trait mints the Pathway's identity:

```rust
#[async_trait]
pub trait Delegator: Send + Sync {
    async fn delegate(&self, owner: &CertIdentity, roles: Vec<String>,
                      pathway_id: &str, ttl: Duration) -> Result<CertPair>;
}
```

The default impl reuses the existing delegation chain: the orchestrator holds a **pathways-bot**
credential whose join-token `impersonate_roles` is the universe of delegatable roles. For each Pathway
it verifies `roles ⊆ owner.roles` (a delegated identity never exceeds the owner), then mints a
**non-renewable**, **bot-name-less** cert via the `issue/tls/impersonate` path
(`TlsCertReq{ renewable:false, bot_name:None, .. }`). Because the existing `issue_tls_impersonate`
handler sets `username = bot_name` (which would misattribute the Pathway to the bot), Pathways adds one
auth route — `POST /auth/v1/issue/tls/delegated` — admitted only to the privileged orchestrator
identity, issuing `TlsCertReq { username: owner, roles: delegated_subset, renewable:false,
bot_name:None, route_to_app: Some(RouteToApp{name:"pathway/<id>", session_id, target_port:0,
cluster}), ttl }`. This is a narrow extension of the existing impersonation model (same non-renewable,
no-bot-name, CA-signed-OID-roles guarantees). The resulting cert doubles as the in-VM agent's tunnel
client identity (CN `pathway/<id>`) and as the seed for per-app egress credentials. It is short-lived
and bounded by the Pathway TTL; on teardown it simply expires (and the owner can be locked for
immediate effect). The key never leaves the guest as a durable secret; it is injected at provision and
lives only for the Pathway.

**Auth API routes**, added to the existing auth `router(state)` (ALPN `pathward-auth`), thin handlers
delegating to `Arc<Orchestrator>` on `AuthState`:

```
POST   /auth/v1/pathways            -> create   (body: CreateReq; identity from client cert)
GET    /auth/v1/pathways            -> list     (owner-scoped; admin sees all)
GET    /auth/v1/pathways/:id        -> get
DELETE /auth/v1/pathways/:id        -> delete
POST   /auth/v1/issue/tls/delegated -> orchestrator-only
```

Caller identity comes from `extract_client_cert(&headers)`, never from the body (a non-owner get
returns the same generic `AccessDenied` as a missing id).

**Host-agent binary (`bins/pathways-host`)** mirrors `bins/relay/src/main.rs`: fetch CA → join
(token, role `pathways-host`) → spawn inventory heartbeat
(`Resource{kind:"pathways_host", labels, spec:caps}`) → open the outbound mTLS tunnel and
`serve_relay_with(tls, host_key, HostRpcHandler{ backend })`, reconnect with backoff. `--backend
firecracker|mock` selects the local `VmBackend`.

**In-VM access agent (`bins/pathway-agent`)** is baked into the guest rootfs. On boot it reads its
injected config (delegated cert/key, CA, proxy addr/sni, pathway id, egress policy) from the config
drive/MMDS, then opens an outbound mTLS tunnel (ALPN `tunnel-tls`) registering as `pathway/<id>` via a
`ChannelHandler` whose `handle(stream)` calls `pw_ssh::server::serve_ssh(stream, host_key,
ca_pubkeys)` — so each bridged user connection becomes an SSH session validated by the existing
`validate_user_cert`. An optional `pw-session` `Recorder` wraps the stream for recording. It also runs
the egress broker described above.

**Additional backends (Should)** — `pw-pathways-cloud-hypervisor` (REST-over-socket),
`pw-pathways-qemu` (QMP + launch args), `pw-pathways-kata` (containerd/shim or OCI). Each implements
`VmBackend`, declares `Capabilities`, and passes `run_conformance`; they drop in via `BackendRegistry`
and run locally or behind the host agent with **no core/API/RBAC/audit change**.

### Data models

`PathwaySpec` (backend-agnostic input):

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct PathwaySpec {
    pub backend: String,
    pub image: ImageSource,          // KernelRootfs{kernel,rootfs} | Oci(String)
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_mib: u32,
    pub network: NetworkMode,        // Tap | Vsock | UserMode | InMemory
    pub egress: EgressPolicy,
    pub labels: BTreeMap<String, String>,
    pub ttl_secs: u64,
    #[serde(skip)] pub identity: Option<InjectedIdentity>, // filled by orchestrator, never client-set
}
pub struct InjectedIdentity { pub cert_pem: String, pub key_pem: String,
                              pub ca_pem: String, pub proxy_addr: String,
                              pub proxy_sni: String, pub pathway_id: String }
```

`Capabilities`:

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct Capabilities {
    pub image_kinds: Vec<ImageKind>,         // KernelRootfs | Oci
    pub network_modes: Vec<NetworkMode>,
    pub max_vcpus: u32, pub max_mem_mib: u32, pub max_disk_mib: u32,
    pub supports_restricted_egress: bool,
    pub supports_snapshot: bool,
}
```

`EgressPolicy`:

```rust
pub enum EgressMode { Restricted, Unrestricted }
pub struct EgressPolicy { pub mode: EgressMode, pub allowed: Vec<String> } // FQDNs/CIDRs
```

`ComputeStatus` state machine:

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Provisioning
    Provisioning --> Ready
    Provisioning --> Failed
    Ready --> Terminating
    Terminating --> Terminated
    Pending --> Failed
    Ready --> Failed
    Terminating --> Failed
    Terminated --> [*]
    Failed --> Terminating
```

`fn can_transition(from: ComputeStatus, to: ComputeStatus) -> bool` enforces the edges; an invalid
transition is rejected without mutating the record.

`Pathway` record (persisted at `/pathways/<id>`):

```rust
#[derive(Clone, Serialize, Deserialize)]
pub struct Pathway {
    pub id: String,
    pub owner: String,
    pub backend: String,
    pub host_id: Option<String>,        // remote backend only
    pub status: ComputeStatus,
    pub handle: Option<VmHandle>,
    pub spec_digest: String,
    pub connect: Option<ConnectInfo>,
    pub labels: BTreeMap<String, String>, // includes owner=<username> for RBAC
    pub created_at: SystemTime,
    pub expires_at: SystemTime,         // independent of record deletion
}
```

Keyspace: `/pathways/<id>` (orchestrator-owned `Pathway` record, no TTL; reaper deletes after
teardown) and `/resources/pathways_host/default/<id>` (host presence, TTL heartbeat). New
`pw-audit` event kinds: `pathway.created`, `pathway.ready`, `pathway.accessed`, `pathway.terminated`,
`pathway.denied`, `pathway.failed`. New `pw_rbac::ResourceKind::Pathway`. New `pw_config` `[pathways]`
section (`PATHWARD_PATHWAYS_*` overrides): `enabled`, `default_backend`, `readiness_timeout`,
`max_total`, per-role limits, host-select labels.

### Error handling

All new code returns `pw_errs::Result`; no `unwrap`/`expect`/`panic`; `#![forbid(unsafe_code)]` and the
`deny(clippy::unwrap_used,…)` lints as elsewhere. Fail-closed rules: a partial provision triggers a
best-effort `destroy`, persists `Failed`, and never returns success; a readiness timeout sets `Failed`
+ teardown + a deadline error; capability mismatch / unknown backend / quota / RBAC / lock are
rejected *before* side effects with the precise `Error` type, audited; a remote channel drop maps to
`Unavailable` and the orchestrator marks `Failed` + reconciles; teardown failure retries with capped
backoff, keeps the record, surfaces `Failed` — the record is never deleted until reclamation is
confirmed or an admin forces it; lock store / backend outage inherits `pw-locks`/`pw-backend`
fail-closed semantics (an outage is never read as "unlocked" or "absent"); non-owner access returns a
generic `AccessDenied` with no existence disclosure. `HostReply::Err(String)` carries remote failures
across the wire; `RemoteBackend` maps them back to typed `Error`s so the core treats local and remote
failures identically.

## Constraints

- **No new trust mechanisms.** Pathways is an orchestrator over existing pathwarden mechanisms
  (identity, tunnel/proxy, RBAC, audit, locks, persistence) — it deliberately avoids introducing new
  trust primitives, minimizing new attack surface.
- **Security/fail-closed rules** (see Error Handling above): partial provisioning never reports
  success; readiness timeouts and capability mismatches reject before side effects; non-owner access
  never discloses existence; teardown failures never silently drop a record; remote channel drops are
  treated as failures pending reconcile.
- **Delegated identity is non-renewable and scoped.** A Pathway's identity must never exceed its
  owner's roles (`roles ⊆ owner.roles`), is non-renewable beyond the Pathway's lifetime, and the guest
  never holds a renewable bot credential, a user private key, or stored per-app secrets — credentials
  for internal apps are obtained per-use, proxy-side.
- **Egress must be transparently intercepted, not guest-configured.** The egress interceptor (TUN +
  stub DNS + userspace TCP/IP reassembly) must capture all outbound guest traffic with **no guest
  reconfiguration**; a backend that cannot supply the required networking primitive (TUN/tap or vsock)
  must declare `supports_restricted_egress:false` and the orchestrator must reject `Restricted`-mode
  creates on it. **Risk (flagged):** this is the most OS-specific, Linux-only, and operationally heavy
  component, and it runs in the guest's data path. Mitigations: the policy core
  (resolve→classify→permit/deny) is a pure, fully unit-tested function independent of the TUN,
  exercised via the Mock packet source; the TUN/`smoltcp` plumbing is isolated behind
  `EgressInterceptor` so the platform-specific surface is one module; `supports_restricted_egress`
  lets backends without the primitive fail closed rather than silently leak. This is a **Must**: no
  explicit-proxy fallback exists.
- **Resource limits live in orchestrator policy, not RBAC.** Numeric resource ceilings
  (vcpu/mem/disk/backend/egress-mode limits) don't fit `pw-rbac`'s allow/deny `Rule` shape, so RBAC is
  kept focused on *who may act on Pathways and ownership* while the orchestrator's `PathwayPolicy`
  governs resource ceilings — a deliberate trade-off to avoid widening the security-critical RBAC
  crate.
- **Remote handles must be serializable and reconcilable.** A control-plane or host-agent restart must
  not leak VMs; this is addressed by a persisted, serializable `VmHandle` plus reconcile loops on both
  sides.
- **Operational burden of real backends.** Real backends need privileged hosts (KVM, tap devices,
  kernel + rootfs images); this is inherent to microVMs. The Mock backend keeps the entire control
  path testable without privileges, and the host-agent model isolates the privileged surface to the
  separately-deployed agent rather than the control plane.
- **Scope (MoSCoW):** Must-tier covers the lifecycle API, the `VmBackend` trait/capability model, the
  mock backend, the Firecracker reference backend, the remote host backend + deployable host agent,
  delegated identity injection, owner-scoped RBAC, tunnel/proxy access, transparently-intercepted
  policy-controlled egress, blocking create-until-ready, TTL/lock-driven teardown decoupled from record
  deletion, and audit. Should-tier: Cloud Hypervisor/QEMU/Kata backends, per-user/cluster quotas,
  session recording, capability negotiation/validation. Could-tier (deferred): snapshot/live-fork, a
  web Pathways portal, an inference-endpoint config resource, Cassowary/other awesome-microvm adapters.
- **Out of scope this iteration:** building a custom hypervisor or kernel (Pathways orchestrates
  existing VM systems only); a general-purpose multi-host scheduler/bin-packer (the remote backend
  only does simple capability/capacity/label matching, not full placement); provisioning the host
  machines themselves (EC2 instance creation, base-image baking — the host agent is deployed onto an
  already-running host); guest OS image building/distribution pipelines (images are supplied as
  inputs).
- **"AWS-hosted Firecracker" assumption:** AWS exposes no public Firecracker API (Lambda/Fargate use it
  internally only), so this is interpreted as the Pathways host agent running on an AWS EC2
  bare-metal instance and driving Firecracker there, reached through the remote host backend — not an
  AWS managed-service API. EC2 instance provisioning and base-image baking are out of scope.

## Rationale

- **One trait, three tunnel roles, zero new trust primitives.** Pathways is an orchestrator over
  existing pathwarden mechanisms. This minimizes new attack surface; the trade-off is that the proxy's
  `Route::Tunnel` dispatch now branches on cert content — kept small and cert-driven (not
  body-driven).
- **`wait_ready` = boot liveness; the orchestrator composes reachability.** This keeps backends
  decoupled from the proxy pool, at the cost of readiness logic living in the orchestrator rather than
  the backend (a soft reinterpretation of the original requirement, called out explicitly).
- **Resource limits in orchestrator policy, ownership/authorization in RBAC.** This avoids widening
  the security-critical `pw-rbac` `Rule` type with numeric fields.
- **`issue/tls/delegated` is a narrow, orchestrator-only extension** of the impersonation model for
  owner attribution and session binding — it preserves the same non-renewable / no-bot-name /
  CA-OID-roles guarantees as the existing model rather than introducing a new one.
- **Egress: transparent TUN capture is Must.** A userspace TUN + stub DNS + `smoltcp` reassembly
  intercepts all guest egress with no guest reconfiguration; the policy core is a pure unit-tested
  function, and the platform-specific TUN plumbing is isolated behind `EgressInterceptor`.
- **Remote handle must be serializable + reconcilable** so that a control-plane or host-agent restart
  never leaks VMs — addressed by persisted `VmHandle` plus reconcile loops on both sides.

## Alternatives

- **Adding `pathway_limits` to `Role`** (instead of a separate orchestrator-level `PathwayPolicy`) was
  considered and **rejected**, in order to avoid widening the security-critical `pw-rbac` `Rule` shape
  with numeric resource fields; RBAC stays focused on access/ownership while the orchestrator owns
  resource ceilings.

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-F2ZZCR9QD17V

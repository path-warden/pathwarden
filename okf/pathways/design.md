---
type: "API Reference"
title: "Design Document — Pathways"
description: "Pathways adds an ephemeralcompute orchestrator to pathwarden: a controlplane component that provisions shortlived, singleowner, networkisolated runtimes (microVMs / sandboxes), bin"
resource: "pathways/design.md"
tags:
  - "pathways"
  - "design"
  - "document"
  - "overview"
  - "requirements"
  - "coverage"
timestamp: "2026-06-30T22:30:32Z"
---
# Design Document — Pathways

> [!summary]
> Mirrors bins/relay/src/main.rs: fetch CA → join (token, role pathways-host) → spawn inventory heartbeat (Resource{kind:"pathwayshost", labels, spec:caps}) → open the outbound mTLS tunnel and...

## 1. Overview

Pathways adds an **ephemeral-compute orchestrator** to pathwarden: a control-plane component that
provisions short-lived, single-owner, network-isolated runtimes (microVMs / sandboxes), binds each to
a **delegated, secret-less identity**, makes it reachable **only through the existing reverse-tunnel +
single-port proxy**, controls its egress, audits it, and reliably reclaims it.

The defining engineering goal is a **backend-agnostic core** with a thin **`VmBackend` trait** that
each VM system implements. The same orchestration logic (lifecycle state machine, persistence,
identity binding, RBAC, quotas, audit, teardown, reconcile) runs unchanged regardless of backend.
Three backends ship in the Must tier:

- **Mock** — fully in-process, for CI (no hypervisor, no privileges).
- **Firecracker** — REST-over-Unix-socket; the reference real backend, runs on the local host.
- **Remote** — forwards the *same trait* over the network to a separately-deployable **Pathways host
  agent** that drives a *local* backend (Firecracker/Mock) on its own box — a test machine, a
  customer fleet, or an AWS EC2 bare-metal instance. This is "reach in by reaching out": the host
  agent dials *out* to the proxy exactly like a relay.

Cloud Hypervisor, QEMU, and Kata are Should-tier adapters behind the identical trait.

The design **reuses pathwarden's existing machinery wherever possible** and adds new trust mechanisms
nowhere: identity = the bot→impersonate delegation chain (`pw-ca`/`services/auth`); access = the
reverse tunnel + proxy bridge (`pw-tunnel`/`services/proxy`); egress credential injection = the app
path (`services/app`); revocation = the lock-watch/cancel mechanism (`services/app/session.rs`);
persistence = the `Backend` trait (`pw-backend`); authorization = `pw-rbac`; audit = `pw-audit`.

### Requirements coverage map

| Requirement | Where addressed |
|---|---|
| 1 Lifecycle API | §3.1 Orchestrator + §3.9 auth routes |
| 2 `VmBackend` abstraction | §3.2 core crate, §4 data models |
| 3 Mock backend | §3.3 |
| 4 Firecracker backend | §3.4 |
| 5 Remote backend + host agent | §3.5, §3.10 host-agent binary |
| 6 State machine / create-until-ready | §3.1, §4.4 |
| 7 Access via tunnel/proxy | §3.6 (tunnel/proxy changes), §3.11 in-VM agent |
| 8 Host networking seam | §3.7 |
| 9 Delegated identity, no secrets | §3.8 |
| 10 Policy-controlled egress | §3.7, §3.11 |
| 11 RBAC + quotas | §3.1 (policy), §3.9 |
| 12 Expiry/teardown/locks/reconcile | §3.1 reaper + reconcile |
| 13 Audit | §3.1 (emit), §4.6 events |
| 14 Additional backends (Should) | §3.12 |
| 15 Session recording (Should) | §3.11 |

---

## 2. Architecture

### 2.1 Component topology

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

There are now **three kinds of reverse tunnel** over the existing `pathward-tunnel-tls` mTLS ALPN,
disambiguated by the registering certificate (§3.6):

1. **Relay** (existing) — app/ssh/kube relays; registered into `RelayPool` keyed by cert CN.
2. **Pathway tunnel** (new) — an in-VM access agent; registered into `RelayPool` keyed by
   `pathway/<id>` so the proxy can bridge a user to a *specific* Pathway.
3. **Host-agent control tunnel** (new) — a host agent; its client `Handle` is handed to the
   **host-agent registry** so the orchestrator can RPC provisioning commands into it.

### 2.2 Crate / service / binary inventory (new)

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

CLI changes: `bins/pathward` gains `pathway create|list|get|delete|ssh`; `bins/pathwardctl` gains
admin `pathway list|delete` (any owner).

---

## 3. Components and Interfaces

### 3.1 The Orchestrator (`services/pathways`)

The orchestration core, backend-agnostic. Mirrors the construction style of `AuthState`.

```rust
pub struct Orchestrator {
    backends: BackendRegistry,              // name -> Arc<dyn VmBackend>
    store: Arc<dyn Backend>,                // pw-backend; keyspace /pathways/<id>
    rbac: Arc<dyn Checker>,                 // pw-rbac
    locks: Arc<dyn LockStore>,              // pw-locks
    audit: Arc<dyn Log>,                    // pw-audit
    registry: Arc<dyn Registry>,            // pw-inventory; host-agent presence
    delegator: Arc<dyn Delegator>,          // §3.8 mints delegated identities
    pool: Arc<RelayPool>,                   // pw-tunnel; readiness + pathway routing
    hosts: Arc<HostRegistry>,               // §3.5 live host-agent control tunnels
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

**`create` flow** (Requirements 1, 2, 6, 8, 9, 10, 11, 12, 13):

1. **Authorize** — `rbac.check_access(owner.identity, ResourceKind::Pathway, Action::Create, labels)`
   where `labels = {owner: owner.username}`. Deny → audit `pathway.denied`, return `AccessDenied`.
2. **Policy/limits** — resolve effective `PathwayLimits` from `policy` for the owner's roles; reject
   if `req.spec` exceeds any limit (backend allow-list, max vcpu/mem/disk, image source, egress mode).
3. **Quota** — count the owner's live Pathways (range-scan `/pathways/`, filter `owner`); reject if
   `>= limits.max_per_owner` or cluster total `>= policy.max_total` → audit `pathway.denied`.
4. **Capability validation** — `let be = backends.get(name)?; spec.validate_against(&be.capabilities())?`
   (Requirement 2.4) — *before* any side effect.
5. **Mint delegated identity** — `delegator.delegate(owner, delegated_roles, pathway_id, ttl)` →
   non-renewable cert/key scoped to `delegated_roles = req.roles ∩ owner.roles ∩ limits.delegatable`
   (Requirement 9). Reject if `req.roles ⊄` that set.
6. **Persist `Pending`** — write `/pathways/<id>` (status `Pending`, owner, backend, spec digest,
   `expires = now + ttl`).
7. **Select host** (remote backends) — `hosts.select(name, &be_caps, &spec.labels)?` else
   `Unavailable` (Requirement 5.5).
8. **Provision** — `be.provision(spec_with_identity)` → `VmHandle`; persist handle; set
   `Provisioning`. On error → best-effort `be.destroy`, set `Failed`, audit `pathway.failed`, return.
9. **Start + wait ready** — `be.start(h)`, then await **both** `be.wait_ready(h, deadline)` *and*
   tunnel registration (`pool` contains `pathway/<id>`), bounded by `readiness_timeout`. Timeout →
   `Failed` + teardown + deadline error (Requirements 6.3/6.4).
10. **Ready** — set `Ready`, persist `ConnectInfo`, audit `pathway.ready`, return the `Pathway`.

**`delete`** — authorize (owner or admin), set `Terminating`, `be.destroy(handle)`, on success delete
record + audit `pathway.terminated`; on failure retry w/ backoff, keep record, surface `Failed`
(Requirement 12.5).

**Background `PathwaysSvc` (`impl Service`)** runs three loops under the supervisor
(`CancellationToken`), mirroring `monitor_lock` and the inventory sweep:

- **Reaper** — every N seconds scan `/pathways/`; any past `expires`, or `Failed` and reclaimable →
  teardown then delete (Requirements 12.1/12.2).
- **Lock watch** — `locks.watch` over owners of live Pathways; on a `Put` for an owner, teardown all
  that owner's live Pathways (Requirement 12.3), reusing the `services/app/session.rs::monitor_lock`
  pattern (lock-active-at-start → immediate teardown).
- **Reconcile** — on startup and periodically, for each persisted Pathway call `be.status(handle)`;
  no live runtime → `Failed`/teardown; (host agents likewise reclaim orphaned VMs whose records are
  gone) — Requirements 12.6, 5.8.

`PathwayPolicy` is a config-sourced `BTreeMap<String /*role*/, PathwayLimits>` (mirrors
`AuthState.group_role_bindings`); effective limits are the most-permissive union across the caller's
roles. **Decision/rationale:** numeric resource limits don't fit `pw-rbac`'s allow/deny `Rule` shape,
so RBAC governs *who may act on Pathways and ownership* (`ResourceKind::Pathway` + owner labels) while
the orchestrator policy governs *resource ceilings/backends/egress*. Keeps the security-critical RBAC
crate focused. (Alternative considered: add `pathway_limits` to `Role`; rejected to avoid widening the
RBAC type.)

### 3.2 Core abstraction (`pw-pathways`)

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

- `VmHandle(pub String)` — opaque, **serializable** so the orchestrator persists it and reconciles
  after a restart. Each backend encodes its own locator (socket path/pid, or `host_id::remote_handle`).
- `Capabilities` declares supported `image_kinds`, `network_modes`, resource ceilings,
  `supports_restricted_egress`, `supports_snapshot` (Requirement 2.3).
- `spec.validate_against(&caps) -> Result<()>` is the single capability gate (Requirement 2.4).
- A `BackendRegistry { map: HashMap<String, Arc<dyn VmBackend>> }` resolves by name; unknown → error
  (Requirement 2.6).

The crate is intentionally dependency-light (`pw-errs`, `pw-identity`, `serde`, `async-trait`,
`tokio`) so every backend crate can depend on it without a cycle — exactly the role `pw-backend` plays
for storage adapters. **Decision:** the boot-vs-reachable split — `wait_ready` covers
process/boot liveness; the *orchestrator* additionally awaits tunnel registration before `Ready`
(§3.1 step 9). This honors the intent of Requirements 4.3/6.2 ("never report an address you can't
connect to") without coupling backends to the proxy's `RelayPool`.

### 3.3 Mock backend (`pw-pathways::mock`, Requirement 3)

In-process, like `MemoryBackend` lives inside `pw-backend`. Provision spins an in-memory task that
advances `Pending→Provisioning→Ready`; `connect_info` yields an in-memory duplex endpoint;
`wait_ready` resolves when that task signals. A `MockControls { fail_provision, ready_delay,
fail_destroy }` knob enables deterministic fault injection (Requirement 3.3). The mock passes
`backendtest::run_conformance` (Requirement 3.4, §6).

### 3.4 Firecracker backend (`pw-pathways-firecracker`, Requirement 4)

Implements `VmBackend` by driving the Firecracker REST API over the per-VM Unix socket
(`reqwest`/hyper unix connector, or hand-rolled `tokio::net::UnixStream` HTTP/1.1):

- `provision` — start the `firecracker` process bound to a fresh socket; `PUT /boot-source`,
  `PUT /drives/rootfs`, `PUT /machine-config` (vcpus/mem), `PUT /network-interfaces/eth0` bound to the
  host networking seam tap (§3.7); inject the delegated identity + agent config via a config drive /
  MMDS / kernel boot args.
- `start` — `PUT /actions {action_type:"InstanceStart"}`.
- `wait_ready` — poll process + socket liveness until the deadline (tunnel registration is awaited by
  the orchestrator).
- `status` — socket/process reachable → derive state; unreachable → `Failed` (Requirement 4.4).
- `destroy` — stop the instance, kill the process, release socket + tap, **idempotently**
  (Requirement 4.4).
- `capabilities` — `image_kinds:[KernelRootfs]`, `network_modes:[Tap]`, ceilings,
  `supports_restricted_egress:true` (Requirement 4.5).

### 3.5 Remote backend + host registry (`pw-pathways-remote`, Requirement 5)

**Wire protocol** — length-prefixed framed RPC (reuse pw-tunnel's `[u32 BE len][payload]` convention)
over one SSH channel per call:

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

**Control side — `RemoteBackend`** implements `VmBackend` by, per call: `pool`-style
`handle.channel_open_session()` on the host's client `Handle`, write the framed `HostCommand`, read
the framed `HostReply`, map `Err` → `pw_errs::Error` (Requirement 5.1). Its `VmHandle` encodes
`host_id::inner_handle`. A channel/host drop → `Unavailable`, surfaced by the orchestrator as `Failed`
+ reconcile (Requirement 5.8).

**Host side — `HostAgentServer`** runs `pw_tunnel::serve_relay_with(stream, host_key, handler)` where
`handler: HostRpcHandler { backend: Arc<dyn VmBackend> }` reads each channel's framed command,
dispatches to its *local* backend, writes the reply.

**`HostRegistry`** (in the orchestrator) holds `host_id -> Arc<Handle>` for live control tunnels plus
each host's advertised `Capabilities`/labels/capacity (also mirrored into `pw-inventory` as
`Resource{kind:"pathways_host"}` for TTL presence). `select(backend, caps, labels)` chooses an
eligible host (capability/capacity/label match) or fails closed (Requirement 5.5). The host agent
authenticates and registers exactly like a relay (join token + mTLS tunnel) and must carry a
`pathways-host` role to be accepted (Requirements 5.3/5.4).

This single mechanism yields all three deployment targets (5.6/5.7): localhost (agent + Mock/FC on one
box), customer fleet, and AWS EC2 `.metal` Firecracker — with **no control-plane code change**.

### 3.6 Tunnel & proxy changes (Requirement 7)

**`pw-tunnel`** (additive, non-breaking):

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

The current `serve_relay(stream, host_key, RelayConfig{verifier,bridge})` is reimplemented as a thin
wrapper that builds a provided `CertRoutedHandler` (the existing read-cert-header → verify → bridge
logic) and calls `serve_relay_with`. Existing relays and tests are unaffected.

The three consumers of `ChannelHandler`:
- `CertRoutedHandler` (existing app/ssh/kube relay behavior — verify cert header, bridge to upstream),
- `HostRpcHandler` (§3.5 — framed provisioning RPC),
- the in-VM agent's handler (§3.11 — hand the raw stream to `pw_ssh::server::serve_ssh`).

**`services/proxy`** — two enumerated changes:
- *Tunnel dispatch* (`Route::Tunnel`): after `connect_proxy`, inspect the verified peer cert
  (`parse_cert_der`): a `pathways-host` role → register into `HostRegistry`; a CN/route of
  `pathway/<id>` → `pool.register("pathway/<id>", handle)`; otherwise the existing relay registration.
- *User access* (`route_relay`, ALPN `proxy-ssh`/`proxy-app`): derive the routing key from the user
  cert's `route_to_app.name`. If it names a Pathway → select `pool` key `pathway/<id>`; for SSH use
  `open_raw` (the SSH cert is the credential, validated in-VM by `serve_ssh`); for app keep the
  cert-header `open` path. No pathway tunnel for the key → `Unavailable` (Requirement 7.4). Existing
  single-relay behavior (`pool.any()`) is retained as the fallback when the cert routes to a plain app.

### 3.7 Host networking seam + egress (Requirements 8, 10)

Networking is **backend-owned** (the seam is the backend itself): the Firecracker backend creates a
tap; CH/QEMU likewise; Kata uses CNI; Mock uses an in-memory pipe (`network_modes` in `Capabilities`).
Teardown releases devices idempotently (Requirement 8.3); setup failure → fail-closed teardown (8.4).

The guest is granted only (a) reach to the proxy `:443` for its control tunnel and (b) policy-gated
egress (8.2). Egress is enforced by the **in-VM agent's transparent interceptor** — a userspace
**TUN device** (the BEAMS `vnet_service` pattern; `tun` crate or raw `/dev/net/tun`) that captures
*all* of the guest's outbound traffic with **no guest reconfiguration** (Requirement 10.3):

```rust
pub struct EgressInterceptor {        // runs inside the guest, in pathway-agent
    tun: TunDevice,                   // owns the guest default route
    policy: EgressPolicy,
    resolver: AppResolver,            // FQDN -> pathwarden app, via the control tunnel
    proxy: ProxyClient,               // dials internal apps over a pathwarden app tunnel
}
```

- **DNS** — the agent injects itself as the guest resolver (`resolv.conf` written at provision) and
  answers queries from a stub server: internal pathwarden app names resolve to interceptor-local
  addresses it owns on the TUN, so resolution is policy-mediated (Requirement 10.5). External names in
  `Unrestricted` mode resolve upstream; in `Restricted` mode, only allow-listed names resolve.
- **TCP/UDP capture** — the agent terminates each intercepted flow off the TUN (a userspace
  TCP/IP stack, e.g. `smoltcp`, reassembles connections), applies `EgressPolicy`, and:
  - internal-app destination → dial it through a pathwarden **app tunnel** with credentials injected
    **proxy-side** (the guest holds no app secrets — Requirement 10.4), reusing the connector
    impersonate→app chain (§3.8) and `services/app`'s JWT injection;
  - allow-listed external destination → forward (NAT) to the host;
  - anything else → **drop** (fail-closed), audited.
- `Unrestricted` mode forwards all non-internal flows; `Restricted` forwards only allow-listed ones.

A backend that cannot supply the interceptor's networking primitive (a TUN/tap or vsock path) declares
`supports_restricted_egress:false`, and the orchestrator rejects `Restricted` creates on it
(Requirement 10.7). The Mock backend models the interceptor with an in-memory packet source so the
policy decision logic (resolve → classify → permit/deny) is unit-testable without a real TUN.

> **Risk (flagged):** the transparent interceptor (TUN + userspace TCP/IP reassembly + stub DNS) is
> the most OS-specific, Linux-only, and operationally heavy component, and it runs in the guest's data
> path. **Mitigations:** (1) the *policy core* (resolve→classify→permit/deny over `EgressPolicy`) is a
> pure, fully unit-tested function independent of the TUN, exercised via the Mock packet source; (2)
> the TUN/`smoltcp` plumbing is isolated behind the `EgressInterceptor` so the platform-specific
> surface is one module; (3) `Capabilities.supports_restricted_egress` lets backends that lack the
> primitive fail closed rather than silently leak. This is now a **Must**: the explicit-proxy fallback
> is removed.

### 3.8 Delegated identity, no static secrets (Requirement 9)

A `Delegator` trait mints the Pathway's identity:

```rust
#[async_trait]
pub trait Delegator: Send + Sync {
    async fn delegate(&self, owner: &CertIdentity, roles: Vec<String>,
                      pathway_id: &str, ttl: Duration) -> Result<CertPair>;
}
```

The default impl reuses the existing delegation chain: the orchestrator holds a **pathways-bot**
credential whose join-token `impersonate_roles` is the universe of delegatable roles. For each Pathway
it (a) verifies `roles ⊆ owner.roles` (so a delegated identity never exceeds the owner —
Requirements 9.2/9.5), then (b) mints a **non-renewable**, **bot-name-less** cert via the
`issue/tls/impersonate` path (`TlsCertReq{ renewable:false, bot_name:None, .. }`).

**Necessary extension (flagged decision):** the current `issue_tls_impersonate` handler sets
`username = bot_name`, which would misattribute the Pathway to the bot. Pathways needs owner
attribution and a session binding, so we add one auth route —
`POST /auth/v1/issue/tls/delegated` — admitted only to the privileged orchestrator identity, that
issues `TlsCertReq { username: owner, roles: delegated_subset, renewable:false, bot_name:None,
route_to_app: Some(RouteToApp{name:"pathway/<id>", session_id, target_port:0, cluster}), ttl }`. This
is a *narrow* extension of the existing impersonation model (same non-renewable, no-bot-name,
CA-signed-OID-roles guarantees), not a new trust mechanism. The resulting cert doubles as the in-VM
agent's **tunnel client identity** (CN `pathway/<id>`, used for the mTLS tunnel registration in §3.6)
and as the seed for per-app egress credentials (§3.7). It is short-lived and bounded by the Pathway
TTL; on teardown it simply expires (and the owner can be locked for immediate effect) — Requirement
9.4. The key never leaves the guest as a durable secret; it is injected at provision and lives only
for the Pathway.

### 3.9 Auth API routes (Requirement 1, 11)

Added to the existing auth `router(state)` (reached via ALPN `pathward-auth` through the proxy), thin
handlers delegating to `Arc<Orchestrator>` newly held on `AuthState`:

```
POST   /auth/v1/pathways            -> create   (body: CreateReq; identity from client cert)
GET    /auth/v1/pathways            -> list     (owner-scoped; admin sees all)
GET    /auth/v1/pathways/:id        -> get
DELETE /auth/v1/pathways/:id        -> delete
POST   /auth/v1/issue/tls/delegated -> §3.8 (orchestrator-only)
```

Caller identity comes from `extract_client_cert(&headers)` (the existing `CertIdentity` path) — never
from the body (Requirement 1.6 non-disclosure: a non-owner get returns the same generic `AccessDenied`
as a missing id).

### 3.10 Host-agent binary (`bins/pathways-host`, Requirement 5)

Mirrors `bins/relay/src/main.rs`: fetch CA → join (token, role `pathways-host`) → spawn inventory
heartbeat (`Resource{kind:"pathways_host", labels, spec:caps}`) → open the outbound mTLS tunnel and
`serve_relay_with(tls, host_key, HostRpcHandler{ backend })`, reconnect with backoff. `--backend
firecracker|mock` selects the local `VmBackend`. Deployable on a laptop, a customer host, or EC2
`.metal`.

### 3.11 In-VM access agent (`bins/pathway-agent`, Requirements 7, 15)

Baked into the guest rootfs. On boot it reads its injected config (delegated cert/key, CA, proxy
addr/sni, pathway id, egress policy) from the config drive / MMDS, then:

- Opens an outbound mTLS tunnel (ALPN `tunnel-tls`) to the proxy and registers as `pathway/<id>` via a
  `ChannelHandler` whose `handle(stream)` calls `pw_ssh::server::serve_ssh(stream, host_key,
  ca_pubkeys)` — so each bridged user connection becomes an SSH session validated by the existing
  `validate_user_cert` (Requirement 7.1/7.2/7.5). Optional `pw-session` `Recorder` wraps the stream
  for recording (Requirement 15).
- Runs the egress broker (§3.7).

### 3.12 Additional backends (Should, Requirement 14)

`pw-pathways-cloud-hypervisor` (REST-over-socket, closest to Firecracker), `pw-pathways-qemu` (QMP +
launch args), `pw-pathways-kata` (containerd/shim or OCI). Each implements `VmBackend`, declares
`Capabilities`, and passes `run_conformance`. They drop in via `BackendRegistry` and run either
locally or behind the host agent — **no core/API/RBAC/audit change** (Requirement 14.5).

---

## 4. Data Models

### 4.1 `PathwaySpec` (backend-agnostic input — Requirement 2.2)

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

### 4.2 `Capabilities` (Requirement 2.3)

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

### 4.3 `EgressPolicy` (Requirement 10)

```rust
pub enum EgressMode { Restricted, Unrestricted }
pub struct EgressPolicy { pub mode: EgressMode, pub allowed: Vec<String> } // FQDNs/CIDRs
```

### 4.4 `ComputeStatus` state machine (Requirement 6)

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
transition is rejected without mutating the record (Requirement 6.5).

### 4.5 `Pathway` record (persisted at `/pathways/<id>`)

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
    pub expires_at: SystemTime,         // independent of record deletion (Req 12.1)
}
```

### 4.6 Backend keyspace & audit events

| Key | Owner | Contents |
|---|---|---|
| `/pathways/<id>` | orchestrator | the `Pathway` record (no TTL; reaper deletes after teardown — Req 12.1) |
| `/resources/pathways_host/default/<id>` | host agent | host presence (TTL heartbeat) |

New `pw-audit` event kinds: `pathway.created`, `pathway.ready`, `pathway.accessed`,
`pathway.terminated`, `pathway.denied`, `pathway.failed` (Requirement 13). New
`pw_rbac::ResourceKind::Pathway`. New `pw_config` `[pathways]` section
(`PATHWARD_PATHWAYS_*` overrides): `enabled`, `default_backend`, `readiness_timeout`, `max_total`,
per-role limits, host-select labels.

---

## 5. Error Handling

All new code returns `pw_errs::Result`; no `unwrap`/`expect`/`panic`; `#![forbid(unsafe_code)]` and
the `deny(clippy::unwrap_used,…)` lints as elsewhere. Specific fail-closed rules:

- **Partial provision** → best-effort `destroy`, persist `Failed`, return the underlying error; never
  a success (Requirements 1.5, 5).
- **Readiness timeout** → `Failed` + teardown + deadline error (6.4).
- **Capability mismatch / unknown backend / quota / RBAC / lock** → reject *before* side effects with
  the precise `Error` (`BadParameter`/`NotFound`/`AccessDenied`), audited (2.4, 2.6, 11, 13.2).
- **Remote channel drop** → `Unavailable` → orchestrator marks `Failed` + reconcile (5.8).
- **Teardown failure** → retry with capped backoff, keep the record, surface `Failed`; never delete
  the record until reclamation is confirmed or an admin forces it (12.5).
- **Lock store / backend outage** → inherits `pw-locks`/`pw-backend` fail-closed semantics (a store
  outage is never read as "unlocked" or "absent").
- **Non-owner access** → generic `AccessDenied`, no existence disclosure (1.6).

`HostReply::Err(String)` carries remote failures across the wire; `RemoteBackend` maps them back to
typed `Error`s so the core treats local and remote failures identically.

---

## 6. Testing Strategy

Follows the project's deep-module + conformance-suite style.

- **Core unit tests** (`pw-pathways`): `spec.validate_against(caps)` accept/reject matrix; `EgressMode`
  gating; `can_transition` edge table (every valid edge passes, every invalid edge rejects — mutation
  sensitive); `BackendRegistry` unknown-name error.
- **Conformance suite** — `pub async fn run_conformance(b: &dyn VmBackend) -> Result<()>` mirroring
  `pw_backend::backendtest::run_conformance`: provision→start→ready→connect→status→destroy roundtrip,
  destroy idempotence, fault-injection error paths. Run in CI against **Mock**; run against
  **Firecracker/CH/QEMU/Kata** behind env gates (`PATHWAYS_FC_TEST=1`, …), exactly as
  `backend-pg`/`backend-dynamo` gate on `PG_TEST_URL`/`DYNAMO_TEST_*`.
- **Orchestrator integration** (MockBackend): full create→ready→delete; RBAC denial; quota rejection;
  capability rejection; **lock teardown** (reuse the `monitor_lock` test pattern — lock Put cancels a
  live Pathway; already-locked owner is torn down immediately); reaper expiry; reconcile orphan
  cleanup after a simulated restart.
- **Remote round-trip** (Requirement 5.6): `HostAgentServer` + `RemoteBackend` over a
  `tokio::io::duplex` (or a real in-process tunnel) driving MockBackend — exercises every
  `HostCommand`/`HostReply`, plus a mid-call channel drop → `Failed` + reconcile.
- **Proxy capstone extension**: a user SSH client → proxy (`proxy-ssh`) → `pool` key `pathway/<id>` →
  in-VM `serve_ssh` backed by an in-memory handler, asserting an end-to-end exec, alongside the
  existing `full_relay_path_*` test.
- **CLI/E2E**: extend `test/e2e.sh` with a Mock-backed path — `pathward pathway create` → poll
  `Ready` → `pathward pathway ssh` exec → `pathward pathway delete`; admin `pathwardctl pathway list`.
- **Tunnel additive changes**: unit tests for `serve_relay_with` + `open_raw` parity with the existing
  `serve_relay`, ensuring the refactor is behavior-preserving for relays.
- **Egress interceptor** (Requirement 10): the policy core (resolve→classify→permit/deny over
  `EgressPolicy`) is unit-tested against the Mock packet source — `Restricted` permits only
  allow-listed destinations and **drops** everything else (boundary: on-list, off-list, and a near-miss
  subdomain); internal-app names resolve to interceptor-local addresses and route through the app
  tunnel; `Unrestricted` forwards external flows. The TUN/`smoltcp`/stub-DNS plumbing is exercised
  behind a Linux-gated integration test (`PATHWAYS_TUN_TEST=1`), like the hypervisor backends.

---

## 7. Key design decisions & risks (summary)

1. **One trait, three tunnel roles, zero new trust primitives.** Pathways is an orchestrator over
   existing pathwarden mechanisms. *Rationale:* minimizes new attack surface; *risk:* the proxy
   `Route::Tunnel` dispatch now branches on cert content — kept small and cert-driven (not body-driven).
2. **`wait_ready` = boot liveness; orchestrator composes reachability.** *Rationale:* keeps backends
   decoupled from the proxy pool; *trade-off:* readiness logic lives in the orchestrator, not the
   backend (a soft reinterpretation of Req 4.3, called out).
3. **Resource limits in orchestrator policy, ownership/authorization in RBAC.** *Rationale:* avoids
   widening the security-critical `pw-rbac` `Rule` with numeric fields.
4. **`issue/tls/delegated` is a narrow, orchestrator-only extension** of the impersonation model for
   owner attribution + session binding — same non-renewable / no-bot-name / CA-OID-roles guarantees.
5. **Egress: transparent TUN capture is Must (§3.7).** A userspace TUN + stub DNS + `smoltcp`
   reassembly intercepts all guest egress with no guest reconfiguration; the policy core
   (resolve→classify→permit/deny) is a pure unit-tested function, and the platform-specific TUN
   plumbing is isolated behind `EgressInterceptor`. *Risk:* most OS-specific, Linux-only,
   data-path-resident component; mitigated by the Mock packet source (tests policy without a TUN) and
   `supports_restricted_egress` fail-closed gating.
6. **Remote handle must be serializable + reconcilable.** *Risk:* a control-plane or host-agent
   restart must not leak VMs; addressed by persisted `VmHandle` + the reconcile loop on both sides
   (Req 12.6, 5.8).
7. **Operational burden (flagged):** real backends need privileged hosts (KVM, tap devices, kernel +
   rootfs images). This is inherent to microVMs; the Mock backend keeps the entire control path
   testable without any of it, and the host-agent model isolates the privileged surface to the
   separately-deployed agent rather than the control plane.
# pw-pathways-remote — Design

## Purpose

`pw-pathways-remote` lets pathwarden run Pathways (VMs) on host agents deployed
*separately* from the control plane — a laptop, a customer fleet box, or an AWS
EC2 bare-metal instance. It is the two halves of one RPC protocol layered on top
of `pw-tunnel`'s reverse-SSH-over-mTLS transport:

- **Host side** ([`HostAgentServer`]) serves the protocol by driving a *local*
  `pw_pathways::VmBackend` (mock or firecracker). It runs inside the `pathways-host`
  binary and exposes no inbound port.
- **Control-plane side** ([`RemoteBackend`]) implements `VmBackend` itself by
  forwarding every lifecycle call to a host agent selected from the
  [`HostRegistry`].

The same spec/capabilities/status types (`PathwaySpec`, `Capabilities`,
`ComputeStatus`, `ConnectInfo`, `VmHandle`) cross the wire as the local trait, so
the orchestration core is byte-for-byte identical for local and remote backends —
provisioning logic, RBAC, audit, and reconcile do not know or care whether a
Pathway runs in-process or behind a host agent (spec §3.5, Requirement 5).

Crate lints: `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`
and `#![forbid(unsafe_code)]`.

## Public API

Re-exported from `lib.rs`:

```rust
// protocol.rs
pub const MAX_FRAME: usize = 1 << 20;   // 1 MiB — generous for a spec carrying injected PEM creds

/// Control-plane → host agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostCommand {
    Capabilities,
    Provision(Box<PathwaySpec>),
    Start(VmHandle),
    WaitReady { handle: VmHandle, timeout_ms: u64 },
    ConnectInfo(VmHandle),
    Status(VmHandle),
    Destroy(VmHandle),
}

/// Host agent → control plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostReply {
    Ok,
    Caps(Capabilities),
    Handle(VmHandle),
    Info(ConnectInfo),
    Status(ComputeStatus),
    Err(String),                        // typed failure string; RemoteBackend maps it back to an Error
}

pub async fn write_frame<S, T>(stream: &mut S, value: &T) -> Result<()>
where S: AsyncWrite + Unpin, T: Serialize;
pub async fn read_frame<S, T>(stream: &mut S) -> Result<T>
where S: AsyncRead + Unpin, T: for<'de> Deserialize<'de>;

// host.rs
pub struct HostRpcHandler { /* backend: Arc<dyn VmBackend> */ }
impl HostRpcHandler { pub fn new(backend: Arc<dyn VmBackend>) -> Self; }
impl pw_tunnel::ChannelHandler for HostRpcHandler { /* one RPC stream per channel */ }

pub struct HostAgentServer;
impl HostAgentServer {
    pub async fn serve<R>(stream: R, host_key: russh::keys::PrivateKey, backend: Arc<dyn VmBackend>) -> Result<()>
    where R: AsyncRead + AsyncWrite + Unpin + Send + 'static;
}

// registry.rs
pub type HostHandle = russh::client::Handle<pw_tunnel::ProxyHandler>;

pub struct HostEntry {
    pub handle: Arc<HostHandle>,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    pub capacity: u32,                  // max concurrent Pathways (0 = unbounded)
    pub in_use: AtomicU32,              // currently-reserved slots
}
impl HostEntry {
    pub fn new(handle: Arc<HostHandle>, caps: Capabilities,
               labels: BTreeMap<String, String>, capacity: u32) -> Self;
}

/// Read-only snapshot of one registered host agent, for the admin console
/// (no live tunnel handle; secret-free — specs/admin-web-ui; Requirement 4.1, 16.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub host_id: String,
    pub caps: Capabilities,
    pub labels: BTreeMap<String, String>,
    pub capacity: u32,
    pub in_use: u32,
    pub unbounded: bool,                // true when capacity == 0
}

#[derive(Default)]
pub struct HostRegistry { /* RwLock<BTreeMap<String, HostEntry>> */ }
impl HostRegistry {
    pub fn new() -> Self;
    pub async fn register(&self, host_id: impl Into<String>, entry: HostEntry);
    pub async fn remove(&self, host_id: &str);
    pub async fn handle(&self, host_id: &str) -> Result<Arc<HostHandle>>;
    pub async fn list(&self) -> Vec<HostInfo>;                        // secret-free snapshot for the admin console
    pub async fn len(&self) -> usize;
    pub async fn is_empty(&self) -> bool;
    pub async fn select(&self, required: &BTreeMap<String, String>)   // label-superset + reserve a slot
        -> Result<(String, Arc<HostHandle>)>;
    pub async fn release(&self, host_id: &str);                       // saturating; missing host = no-op
}

// remote.rs
pub struct RemoteBackend { /* name, hosts, caps, select_labels, channels */ }
impl RemoteBackend {
    pub fn new(name: impl Into<String>, hosts: Arc<HostRegistry>,
               caps: Capabilities, select_labels: BTreeMap<String, String>) -> Self;
}
impl pw_pathways::VmBackend for RemoteBackend { /* forwards every call over RPC */ }

pub async fn register_host(
    registry: &HostRegistry, host_id: impl Into<String>, host: Arc<HostHandle>,
    labels: BTreeMap<String, String>, capacity: u32,
) -> Result<()>;                        // queries Capabilities over a transient channel, then registers
```

## Architecture & Implementation

### protocol.rs — framed JSON RPC

Each frame is `[u32 big-endian length][serde_json payload]`, reusing `pw-tunnel`'s
length-prefix framing convention. `write_frame` serializes the value with
`serde_json::to_vec`, rejects payloads over `MAX_FRAME` (1 MiB) with
`bad_parameter`, then writes the 4-byte big-endian length, the body, and flushes.
`read_frame` reads 4 bytes, rejects any length over `MAX_FRAME` *before*
allocating (bounding memory against a hostile length prefix), reads exactly that
many bytes, and `serde_json::from_slice`s them. Encode/decode failures map to
`internal`; IO failures to `unavailable`.

`HostCommand`/`HostReply` are the request/reply enums. `Provision` boxes the
`PathwaySpec` (it is the largest variant — it carries injected PEM credentials).
`WaitReady` carries an absolute timeout flattened to `timeout_ms` so no monotonic
`Instant` crosses the wire.

### host.rs — serve side

`HostAgentServer::serve(stream, host_key, backend)` runs the inner SSH server via
`pw_tunnel::serve_relay_with(stream, host_key, Arc::new(HostRpcHandler::new(backend)))`.
The host agent is the SSH *server*; the control plane is the SSH *client* opening
channels toward it — the same reverse-tunnel posture as an app relay, so the host
needs no inbound port.

`HostRpcHandler` implements `pw_tunnel::ChannelHandler`. Its `handle` runs a loop
on one channel-stream: `read_frame` a `HostCommand` (a read error is treated as
EOF / clean channel close → `Ok(())`), `dispatch` it against the local
`Arc<dyn VmBackend>`, and `write_frame` the `HostReply`. One channel therefore
carries a *sequence* of request/reply frames, not a single call. `dispatch` maps
each command to the matching `VmBackend` method; a backend `Err` becomes
`HostReply::Err(e.to_string())` (via `reply_unit` for the unit-returning calls),
so failures travel as data rather than tearing down the channel.

### registry.rs — host-agent registry + capacity reservation

`HostRegistry` wraps `RwLock<BTreeMap<host_id, HostEntry>>`, keyed by the host's
certificate identity. Each `HostEntry` holds the live control-tunnel `Arc<Handle>`,
the host's advertised `Capabilities`/`labels`, an advertised `capacity`, and an
atomic `in_use` counter.

`select(required)` walks entries in order and returns the first whose labels are a
*superset* of `required` (`labels_match`: every required key present with an equal
value) **and** for which a capacity slot can be atomically reserved. `reserve`:

- `capacity == 0` → unbounded: `fetch_add(1)` and succeed.
- otherwise a CAS loop loads `in_use`, fails if `cur >= capacity`, else
  `compare_exchange(cur, cur+1)` — so two concurrent selectors can never overshoot
  capacity.

If no host qualifies, `select` returns `unavailable("no eligible host agent
available")` — fail-closed (Requirement 5.5). `release` does a saturating
`fetch_update(|v| v.saturating_sub(1))`; a missing host is a no-op. The
caller (`RemoteBackend`) owns the reserve/release lifecycle: a slot is reserved at
`select` time and released on provision failure or at teardown.

`list()` projects every registered `HostEntry` into a secret-free `HostInfo` for
the admin console (Requirement 4.1): `host_id`, advertised `caps`/`labels`/
`capacity`, the live `in_use` reservation counter (`load(SeqCst)`), and
`unbounded = (capacity == 0)`. The backing `BTreeMap` yields hosts already sorted
by id, and **no tunnel handle is exposed** — the console sees fleet utilization
without any capability to drive a host.

### remote.rs — control side (`RemoteBackend`)

`RemoteBackend` implements `VmBackend`. It holds the `HostRegistry`, the fleet's
advertised `caps` (returned verbatim from `capabilities()` for orchestrator-side
validation), `select_labels` a host must carry, and a
`Mutex<HashMap<host_id, Arc<Mutex<RpcChannel>>>>` of persistent channels, where
`type RpcChannel = russh::ChannelStream<russh::client::Msg>`.

**One persistent channel per host, serialized.** `channel_for(host_id)` returns
the cached channel if present, else opens a fresh SSH session
(`handle.channel_open_session().into_stream()`) and caches it. `call(host_id, cmd)`
takes the per-host `Arc<Mutex<RpcChannel>>`, locks it (serializing all RPCs to that
host onto its single channel), and runs `try_call` (`write_frame` the command,
`read_frame` the reply). **On any IO error it drops the lock, evicts the cached
channel (`drop_channel`), and returns the error** — so the next call to that host
transparently reopens a fresh channel. This keeps channel setup cost off the hot
path while self-healing after a transport hiccup.

**Host-routed handles.** `provision` returns a `VmHandle` of the form
`host_id::inner` (`compose_handle`); every later call `split_handle`s it back into
`(host_id, inner)` so the call routes to the *same* host that created the runtime.
A handle without `::` is `bad_parameter`.

**provision** merges `select_labels` with the spec's labels, calls
`registry.select(&required)` (which *reserves a capacity slot*), then RPCs
`Provision(Box::new(spec.clone()))`. On a `Handle` reply it composes the routed
handle; on any other reply or an error it **releases the reserved slot** before
returning the error — so a failed provision never leaks capacity.

**destroy** releases the slot after the runtime is gone. If the host is already
disconnected (`registry.handle` errors) it returns `Ok(())` — a disconnected host
has already lost the runtime, so teardown is idempotently done.

**status** returns `ComputeStatus::Failed` if the host is disconnected, and also
maps any RPC error to `Failed` — a host that has dropped makes its Pathways
unreachable, and the orchestrator turns `Failed` into reconcile (Requirement 5.8).

**register_host** is the proxy's tunnel-dispatch entry point when a `pathways-host`
agent connects: it opens a *transient* channel, RPCs `Capabilities`, and registers
a `HostEntry` carrying the live handle + advertised caps/labels/capacity.

**The `identity` must survive the wire.** `PathwaySpec.identity:
Option<InjectedIdentity>` carries the orchestrator-minted delegated certificate
into the guest. Because the spec is serialized into `HostCommand::Provision` and
deserialized on the host agent, that field is annotated `#[serde(default)]` (not
`#[serde(skip)]`, which would silently drop it on the wire and leave a remote guest
with no identity). The regression test `injected_identity_survives_the_wire`
provisions through a real in-process host agent and asserts the captured spec still
carries `cert_pem`/`pathway_id`. API safety does not depend on serde here: the
orchestrator unconditionally overwrites `identity` with a freshly-minted value
before provisioning, so any client-supplied value is discarded regardless.

## Data / Control Flow

### Wire frame

```
[ u32 big-endian length ][ length bytes of serde_json(HostCommand | HostReply) ]
   length <= MAX_FRAME (1 MiB), checked on both write and read before allocation
```

### Persistent-channel-per-host RPC

```
CONTROL PLANE (SSH client)                         HOST AGENT (SSH server)
  RemoteBackend                                      HostAgentServer / HostRpcHandler
  ----------------------------------                 --------------------------------
  register_host:
    channel_open_session (transient) ----frame----> [Capabilities]
                          <----frame--------------- [Caps(..)]   -> HostRegistry::register

  provision(spec):
    select() -> host_id (+reserve slot)
    channel_for(host_id):  open + cache ----------\
       Arc<Mutex<RpcChannel>>  (one per host)      \
    call() locks the channel:                       v
       write_frame(Provision(spec)) ----frame----> dispatch -> backend.provision
                          <----frame-------------- [Handle(inner)]
    compose_handle -> "host_id::inner"

  start/wait_ready/connect_info/status/destroy(handle):
    split_handle -> (host_id, inner)
    call(host_id): reuse the SAME cached channel --> dispatch -> backend.<method>
                          <----frame-------------- [Ok | Info | Status | Err]

  (on IO error in call: drop_channel(host_id); next call reopens a fresh channel)
```

1. **Acceptance.** When a `pathways-host` tunnel connects, the proxy/orchestrator
   calls `register_host`, which queries `Capabilities` and stores the live handle.
2. **Provision.** `RemoteBackend::provision` selects an eligible host (reserving a
   slot), opens/caches that host's persistent channel, and RPCs `Provision`. The
   returned handle is `host_id::inner`.
3. **Subsequent calls** route by `host_id` over the same cached channel, serialized
   by the per-host mutex.
4. **Teardown / failure.** `destroy` releases the slot; a dropped host yields
   `Failed` on status and treated-done on destroy.

## Key Design Decisions & Rationale

- **Same types on the wire as the local trait.** `PathwaySpec`/`Capabilities`/
  `ComputeStatus`/`VmHandle` serialize directly into the RPC, so the orchestrator's
  provisioning/validation/reconcile code is identical for local and remote
  backends — the remote path adds no special cases to the core.
- **Reverse tunnel, no inbound port.** The host agent is the SSH server and dials
  *out* over mTLS; the control plane opens channels toward it. Host agents on
  customer fleets or EC2 need no inbound firewall rules — the same posture as app
  relays, reusing `pw-tunnel`.
- **One persistent channel per host, serialized by a mutex.** Reusing a single
  channel amortizes SSH session-open cost across a host's whole lifecycle; the
  per-host `Mutex` serializes its request/reply frames so the simple
  one-frame-in/one-frame-out protocol stays correct without per-call sequence IDs.
- **Self-healing channel on IO error.** Dropping the cached channel on any IO
  error means a transient transport failure costs one reopen, not a permanent dead
  channel — without a heartbeat or liveness protocol.
- **Host-routed handles (`host_id::inner`).** Encoding the owning host into the
  handle makes routing stateless: any later call re-derives its target host from
  the handle alone, so `RemoteBackend` needs no handle→host map and handles survive
  serialization/reconcile.
- **Atomic capacity reservation with reserve-at-select / release-on-failure.**
  Reserving the slot inside `select` (under the same read lock, via a CAS) prevents
  two provisions racing past capacity; releasing on provision failure or teardown
  keeps `in_use` honest. `capacity == 0 = unbounded` keeps the common
  single-tenant host trivial.
- **Fail-closed selection.** If no host's labels/capacity qualify, `select` errors
  rather than placing the Pathway somewhere ineligible (Requirement 5.5).
- **Secret-free console snapshot (`HostInfo`/`list`).** The registry value
  (`HostEntry`) holds a live control-tunnel `Handle` — a capability to drive the
  host. To let the admin console enumerate the fleet's capacity/labels/utilization
  without leaking that handle, `list()` returns a projected `HostInfo` carrying only
  inert, displayable data (`unbounded` precomputed from `capacity == 0` so the UI
  need not special-case zero). The registry stays the single source of truth; the
  console reads a copy.
- **Dropped host → `Failed`, destroy idempotent.** A disconnected host can't be
  reached, so its runtimes report `Failed` (driving reconcile) and `destroy`
  succeeds as a no-op (the runtime is already gone). This avoids wedging teardown
  on an unreachable host.
- **`identity` is `#[serde(default)]`, not `#[serde(skip)]`.** It must cross the
  wire to reach a remote guest; skipping it would strip the delegated identity in
  transit. Client-supplied values stay harmless because the orchestrator overwrites
  the field before provisioning.

## Dependencies

- **Internal:** `pw-errs` (`Error`/`Result`), `pw-pathways` (`VmBackend`,
  `PathwaySpec`, `Capabilities`, `ComputeStatus`, `ConnectInfo`, `VmHandle`,
  `InjectedIdentity`; tests use `MockBackend`/`MockControls`/`run_conformance`),
  `pw-tunnel` (`serve_relay_with`, `ChannelHandler`, `RwStream`, `ProxyHandler`,
  `generate_host_key`, `connect_proxy`).
- **External:** `russh` (`client::{Handle, Msg}`, `ChannelStream`,
  `keys::PrivateKey`); `serde` + `serde_json` (frame codec); `async-trait`;
  `tokio` (`io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt}`,
  `sync::{Mutex, RwLock}`, `duplex` in tests); `std::sync::atomic` (capacity CAS).

## Testing

`registry.rs` unit tests:

- `label_matching_requires_superset` — `labels_match` superset/missing-key cases.
- `select_fails_closed_when_empty` — empty registry: `select` and `handle` error.
- `reserve_enforces_capacity` — CAS capacity enforcement, saturating release frees
  a slot, `capacity == 0` is unbounded.
- `list_reports_capacity_and_utilization` — `list()` returns hosts sorted by id,
  each with its `capacity`, live `in_use` (a prior `select` reservation is
  observable), `labels`, and `unbounded` (true for the `capacity == 0` host).
- `list_omits_removed_hosts` / `list_is_empty_when_no_hosts` — `remove` drops a
  host from the snapshot, and an empty registry lists nothing.

`lib.rs` integration tests spin up a real in-process host agent over a
`tokio::io::duplex` pipe (`wired_registry`): `HostAgentServer::serve` on one end, a
`connect_proxy` client handle on the other, registered via `register_host`.

- `remote_lifecycle_roundtrip_over_rpc` — full provision→start→wait_ready→status→
  connect_info→destroy over RPC; asserts the handle is host-routed (`host-1::…`).
- `remote_passes_conformance_suite` — `run_conformance` against `RemoteBackend`, so
  the remote backend satisfies the same backend contract as local ones.
- `provision_failure_propagates_across_the_wire` — a `MockControls{fail_provision}`
  surfaces as a `provision` error on the control side.
- `no_eligible_host_fails_closed` — provision against an empty registry errors.
- `dropped_host_makes_status_failed` — after `registry.remove`, `status` is
  `Failed` and `destroy` is a no-op success.
- `injected_identity_survives_the_wire` — regression for the serde fix: a
  `CapturingBackend` records the provisioned spec's `identity`, proving the injected
  PEM/`pathway_id` survive `HostCommand::Provision` serialization.
- `host_selection_respects_labels` — a `RemoteBackend` requiring a `zone` label the
  host lacks fails selection closed.

No `#[ignore]`d tests. The cross-component capstone (real proxy mTLS dispatch +
orchestrator) lives in `services/pathways`.

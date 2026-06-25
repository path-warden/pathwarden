# pw-pathways-firecracker — Design

## Purpose

`pw-pathways-firecracker` is the **Must-tier reference real `VmBackend`** for
pathwarden's Pathways subsystem (specs/pathways §3.4). It implements the
backend-agnostic `pw_pathways::VmBackend` lifecycle contract by driving a real
[Firecracker](https://firecracker-microvm.github.io/) microVM: it spawns the
`firecracker` process bound to a per-VM Unix API socket, configures the guest
(machine config, boot source, rootfs drive, tap network interface) over
Firecracker's HTTP/1.1 REST API, injects the delegated identity via MMDS (so no
static secret is written to disk), and boots the instance. Teardown reaps the
process by pid, releases the tap device, and removes the socket — idempotently.

The crate **compiles on all platforms** (the `ip` and `kill` shell-outs are
runtime concerns, not compile-time ones) and **runs on Linux with KVM**. It
implements the same `VmBackend` trait as the in-process `MockBackend` and passes
`pw_pathways::run_conformance`, so the orchestrator core treats it
indistinguishably from any other backend. Because a live run needs a real
`firecracker` binary, KVM, and a kernel+rootfs image, the conformance test is
env-gated behind `PATHWAYS_FC_TEST=1`.

Crate lints enforce the no-panic discipline of the `VmBackend` contract:
`#![forbid(unsafe_code)]` and
`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`.

## Public API

The crate exposes a config struct and the backend type; the per-VM handle
(`FcHandle`) and the HTTP/networking helpers are private implementation detail.

```rust
/// Static configuration for the Firecracker backend (paths + a host networking base).
#[derive(Debug, Clone)]
pub struct FirecrackerConfig {
    /// Path to the `firecracker` binary.
    pub binary: String,
    /// Directory for per-VM API sockets.
    pub run_dir: String,
    /// Host CIDR template assigned to each VM's tap (the host side), e.g. `172.16.0.1/30`.
    pub host_cidr: String,
}

impl Default for FirecrackerConfig {
    /// binary = "firecracker", run_dir = "/run/pathways", host_cidr = "172.16.0.1/30".
    fn default() -> Self;
}

/// The Firecracker backend.
pub struct FirecrackerBackend { /* config: FirecrackerConfig, counter: AtomicU64 */ }

impl FirecrackerBackend {
    pub fn new(config: FirecrackerConfig) -> Self;
}

#[async_trait]
impl pw_pathways::VmBackend for FirecrackerBackend {
    fn name(&self) -> &str;                                  // "firecracker"
    fn capabilities(&self) -> Capabilities;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    async fn start(&self, handle: &VmHandle) -> Result<()>;
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
}
```

`FirecrackerBackend` holds an `AtomicU64` counter used to derive a unique,
monotonically increasing id per provisioned VM (`fc-{n}`, socket `{run_dir}/fc-{n}.sock`,
tap `fc{n}tap`). `new` simply stores the config and seeds the counter at 0.

### The opaque handle

The orchestrator only sees a `VmHandle` (an opaque `String`). Internally the
backend serializes a private `FcHandle` to JSON and wraps it in the `VmHandle`:

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FcHandle { id: String, socket: String, tap: String, pid: u32 }

impl FcHandle {
    fn encode(&self) -> Result<VmHandle>;            // serde_json -> VmHandle::new(json)
    fn decode(h: &VmHandle) -> Result<FcHandle>;     // serde_json::from_str(h.as_str())
}
```

`encode` failures map to `Error::internal`; `decode` failures (a malformed or
foreign handle) map to `Error::bad_parameter`. Carrying the `socket`, `tap`, and
`pid` inside the handle makes every later method (`start`/`wait_ready`/`status`/
`destroy`) stateless with respect to the backend struct — all the per-VM state it
needs travels in the handle.

## Architecture & Implementation

The backend has three source files:

- `lib.rs` — the `VmBackend` impl, the `FcHandle` handle, the `configure`
  sequence, and the `pid_alive`/`kill_pid` process helpers.
- `http.rs` — a hand-rolled HTTP/1.1-over-Unix-socket client for the Firecracker
  REST API.
- `net.rs` — the host tap-device networking seam (`ip`-command shell-outs).

### REST over a per-VM Unix socket (`http.rs`)

Firecracker exposes its control API as REST on a per-VM Unix domain socket;
configuration is a sequence of `PUT` requests with JSON bodies, each answered
with `204 No Content`. Rather than pull in a full HTTP stack, the crate
hand-rolls exactly the two verbs it needs over a `tokio::net::UnixStream`:

- `put(socket, path, body)` — writes a `PUT` request and succeeds on any 2xx.
- `get(socket, path)` — issues a `GET` and returns `(status_is_2xx, body)`.

The shared `raw` helper connects the `UnixStream`, formats a fixed request head
(`{method} {path} HTTP/1.1` with `Host: localhost`, `Content-Type:
application/json`, an explicit `Content-Length`, and `Connection: close`),
writes head then body, flushes, and `read_to_end`s the whole response. Because
`Connection: close` is requested, the server closing the socket bounds the read.
Success is detected by a `HTTP/1.1 2` / `HTTP/1.0 2` status-line prefix; the
response body is split off after the `\r\n\r\n` header terminator for callers
(`get`) that need it. `put` wraps `raw` via `request`, which converts a non-2xx
into `Error::unavailable` carrying the (lossy-decoded) response text. Every
socket/IO failure maps to `Error::unavailable`. This is deliberately minimal — no
chunked-transfer or keep-alive handling — which is sufficient for Firecracker's
small fixed-shape replies.

### Host networking: tap device per VM (`net.rs`)

Each VM gets a dedicated Linux tap device, created via `ip` shell-outs. The
helpers are **idempotent** so a partial setup is cleaned up on failure and
`destroy` never leaks:

- `create_tap(tap, host_cidr)` — first `ip link del tap` (ignored) to clear any
  stale device, then `ip tuntap add <tap> mode tap`, `ip addr add <host_cidr>
  dev <tap>`, and `ip link set <tap> up`. The host CIDR (the host side of the
  point-to-point link) lets the guest reach the proxy and route egress. Any
  non-success exit maps to `Error::unavailable`.
- `delete_tap(tap)` — `ip link del <tap>` with the error ignored, so a
  missing device is treated as success.

`net.rs` is Linux-only at runtime (the `ip` commands fail elsewhere) but
compiles everywhere.

### `provision` — networking-first, then spawn, then configure

`provision` (specs/pathways Requirement 8.4) orders its steps so a failure tears
down cleanly:

1. Reject `ImageSource::Oci` with `Error::bad_parameter` — Firecracker requires a
   `KernelRootfs { kernel, rootfs }` image; extract those paths.
2. `counter.fetch_add(1, SeqCst)` → `n`, deriving `id = fc-{n}`,
   `socket = {run_dir}/fc-{n}.sock`, `tap = fc{n}tap`.
3. **Networking first:** `net::create_tap`. If it fails, immediately
   `net::delete_tap` (cleanup) and return the error — nothing has been spawned yet.
4. Remove any stale socket file, then spawn `firecracker --api-sock <socket>`.
   Spawn failure maps to `Error::unavailable`. Capture `pid = child.id()` (0 if
   unavailable).
5. **`drop(child)` — not `mem::forget`.** Tokio's `Child` does **not** kill the
   process on drop (`kill_on_drop` is false), so dropping the handle detaches the
   microVM and leaves it running; teardown later reaps it by pid. Dropping (rather
   than `mem::forget`) is the correct choice: it releases the Rust-side `Child`
   bookkeeping without orphaning OS resources, and avoids the leak `mem::forget`
   would cause.
6. `configure(socket, tap, spec, kernel, rootfs)`. If configuration fails, run
   the full compensating teardown — `delete_tap`, `kill_pid`, remove socket — and
   return the error.
7. Encode and return the `FcHandle`.

### `configure` — the REST setup sequence

`configure` waits for the API socket to appear (up to 50 × 20 ms polling
`tokio::fs::metadata`), then issues the ordered `PUT`s that build the guest:

- `PUT /machine-config` — `{ vcpu_count, mem_size_mib }`, with floors
  `spec.vcpus.max(1)` and `spec.mem_mib.max(128)`.
- `PUT /boot-source` — `{ kernel_image_path, boot_args:
  "console=ttyS0 reboot=k panic=1 pci=off" }`.
- `PUT /drives/rootfs` — `{ drive_id: "rootfs", path_on_host, is_root_device:
  true, is_read_only: false }`.
- `PUT /network-interfaces/eth0` — `{ iface_id: "eth0", host_dev_name: <tap> }`,
  wiring the guest NIC to the host tap created in `provision`.
- `PUT /mmds` — only when `spec.identity` is `Some`. Injects the delegated
  identity and agent config under a `pathways` object (`cert_pem`, `key_pem`,
  `ca_pem`, `proxy_addr`, `proxy_sni`, `pathway_id`). MMDS (the guest metadata
  service) delivers these secrets in-memory to the guest with **no static secret
  on disk**.

Any failed `PUT` short-circuits with the `Error::unavailable` produced by the
HTTP layer, which `provision` turns into a clean teardown.

### `start`, `wait_ready`, `status`

- `start` decodes the handle and issues
  `PUT /actions` with body `{"action_type":"InstanceStart"}`, booting the
  configured instance.
- `wait_ready` polls **process/boot liveness only** (tunnel-registration
  readiness is composed by the orchestrator on top of this). Each loop: if the
  pid is alive *and* `GET /` (instance-info) returns 2xx, the API and thus the VM
  is up → `Ok(())`. If the process has exited → `Error::unavailable("firecracker
  process exited")`. On reaching `deadline` →
  `Error::unavailable("firecracker readiness deadline elapsed")`. Otherwise sleep
  100 ms and retry.
- `status` decodes the handle; a dead pid → `ComputeStatus::Failed`; otherwise
  `GET /` returning 2xx → `ComputeStatus::Ready`, anything else →
  `ComputeStatus::Failed`. (It never returns an error in normal operation — a
  failed probe is reported as `Failed` status, not an `Err`.)

`pid_alive` probes existence without signaling via `kill -0 <pid>` (treating
pid 0 as not-alive). `kill_pid` sends `kill -TERM <pid>` (no-op for pid 0) and
ignores the result.

### `connect_info`

Returns a `ConnectInfo { tunnel_key: "pathway/{id}" }`. This is the orchestrator's
key for correlating the booted VM's outbound tunnel registration; the backend
does not itself open the tunnel.

### `destroy` — idempotent teardown

`destroy` decodes the handle and best-effort runs all three reclamations,
ignoring every error: `kill_pid(pid)`, `net::delete_tap(tap)`, and
`remove_file(socket)`, then returns `Ok(())`. Because each underlying helper
treats "already gone" as success, calling `destroy` twice — or on a handle whose
VM never fully provisioned — both succeed, satisfying the conformance suite's
idempotency requirement.

### Capabilities

```rust
Capabilities {
    image_kinds: vec![ImageKind::KernelRootfs],   // Firecracker boots a kernel + rootfs, not OCI
    network_modes: vec![NetworkMode::Tap],         // host tap device per VM
    max_vcpus: 32,
    max_mem_mib: 131_072,                          // 128 GiB
    max_disk_mib: 1_048_576,                       // 1 TiB
    supports_restricted_egress: true,
    supports_snapshot: false,
}
```

The orchestrator validates each `PathwaySpec` against this set before
provisioning. Declaring only `ImageKind::KernelRootfs` is what causes an OCI spec
to be rejected at validation time (see the `oci_image_rejected_by_capability`
test) — and Firecracker has no OCI runtime path. `supports_snapshot` is `false`
(this adapter does not drive Firecracker's snapshot API).

## Key Design Decisions & Rationale

- **Hand-rolled HTTP-over-UnixStream instead of an HTTP crate.** Firecracker's
  API surface used here is a handful of fixed `PUT`s and one `GET`, all with
  small JSON bodies and `Connection: close`. A bespoke ~70-line client over
  `tokio::net::UnixStream` avoids a heavyweight HTTP/hyper dependency and the
  Unix-socket connector glue it would need, while keeping the crate
  `forbid(unsafe_code)` and panic-free.

- **`drop(child)`, not `mem::forget`.** The microVM must outlive the `provision`
  call, and tokio's `Child` does not kill on drop, so dropping detaches the
  process cleanly. `mem::forget` would additionally leak the `Child`'s internal
  state; dropping is both correct and tidy. Teardown reaps by pid, so the backend
  never needs to retain the `Child`.

- **Networking-first provisioning with compensating cleanup.** Creating the tap
  before spawning means a networking failure costs nothing else; and every later
  failure (`configure`) runs a full teardown (tap + process + socket), so a
  half-built VM never leaks host resources (Requirement 8.4).

- **MMDS for identity, no secret on disk.** The delegated cert/key/CA and proxy
  coordinates are pushed into the guest's in-memory metadata service rather than
  baked into the rootfs, keeping the short-lived delegated identity off
  persistent storage.

- **Self-describing handle.** Encoding `socket`/`tap`/`pid` into the opaque
  `VmHandle` makes every post-provision method stateless and lets the
  orchestrator persist/restore VM references without the backend holding a map.

- **Liveness-only `wait_ready`.** The backend deliberately reports only
  process/boot readiness; application/tunnel readiness is layered on by the
  orchestrator, keeping the backend contract narrow and uniform across adapters.

- **Idempotent, best-effort `destroy`.** Ignoring "already gone" errors on all
  three reclamation steps makes repeat/unknown-handle teardown safe, which the
  conformance suite explicitly exercises.

## Dependencies

### Internal (pw-*)

- `pw-errs` — the shared `Error`/`Result` types (`unavailable`, `bad_parameter`,
  `internal`).
- `pw-pathways` — the `VmBackend` trait and its data types (`Capabilities`,
  `ComputeStatus`, `ConnectInfo`, `ImageKind`, `ImageSource`, `NetworkMode`,
  `PathwaySpec`, `VmHandle`), plus `run_conformance` for the gated suite.

### External

- `async-trait` — for the `#[async_trait]` `VmBackend` impl.
- `serde` / `serde_json` — `FcHandle` (de)serialization and building the JSON
  REST bodies via `serde_json::json!`.
- `tokio` — async runtime: `process::Command` (spawn firecracker, run
  `kill`/`ip`), `net::UnixStream`, `io::{AsyncReadExt, AsyncWriteExt}`, `fs`
  (socket file management), and `time::sleep`.
- The standard library `std::process::Command` is used (synchronously) for the
  fast `kill -0` liveness probe.

## Testing

Unit tests live in `lib.rs` under `#[cfg(test)]` (with
`#![allow(clippy::unwrap_used, clippy::expect_used)]` scoped to the test module):

- `handle_roundtrips` — `FcHandle::encode` then `decode` preserves `id` and
  `pid`, confirming the opaque-handle (de)serialization.
- `capabilities_declare_kernel_rootfs_and_tap` — asserts the advertised
  capabilities contain `ImageKind::KernelRootfs`, `NetworkMode::Tap`, and
  `supports_restricted_egress`.
- `oci_image_rejected_by_capability` — builds an `ImageSource::Oci` spec and
  asserts `spec.validate_against(&caps)` is an error, proving the capability set
  fails OCI specs closed before any provisioning.

The **live conformance** test is env-gated:

- `firecracker_conformance_gated` (`#[tokio::test]`) — returns early (printing a
  skip notice) unless `PATHWAYS_FC_TEST=1` is set; otherwise constructs a
  `FirecrackerBackend` and runs `pw_pathways::run_conformance`, which drives the
  full provision → start → wait_ready → status(Ready) → connect_info → destroy
  lifecycle plus the destroy-idempotency and capability-consistency checks
  against a real microVM (requiring a `firecracker` binary, KVM, and a
  kernel+rootfs). This mirrors how `backend-pg`/`backend-dynamo` gate their live
  suites.

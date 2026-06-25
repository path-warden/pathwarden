# pw-pathways-cloud-hypervisor — Design

## Purpose

`pw-pathways-cloud-hypervisor` is a **Should-tier** `VmBackend` adapter
(specs/pathways §3.12; Requirement 14) that drives a
[Cloud Hypervisor](https://www.cloudhypervisor.org/) microVM. It is a real,
working adapter — not a skeleton — and is structurally very close to the
Firecracker reference backend: Cloud Hypervisor also exposes an HTTP REST API on
a per-VM Unix socket. The difference is the API shape: the entire VM is described
in one `PUT /api/v1/vm.create` body, then booted with `PUT /api/v1/vm.boot`.

The adapter compiles everywhere and runs on Linux with KVM. It implements the
same `pw_pathways::VmBackend` contract as every other backend and passes
`pw_pathways::run_conformance`, so it **drops into the orchestrator's registry
with no core changes**. Live conformance is env-gated behind `PATHWAYS_CH_TEST=1`.

Crate lints: `#![forbid(unsafe_code)]` and
`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`, upholding
the no-panic `VmBackend` discipline.

## Public API

```rust
/// Static configuration for the Cloud Hypervisor backend.
#[derive(Debug, Clone)]
pub struct CloudHypervisorConfig {
    pub binary: String,     // default "cloud-hypervisor"
    pub run_dir: String,    // default "/run/pathways-ch"
}

impl Default for CloudHypervisorConfig { fn default() -> Self; }

/// The Cloud Hypervisor backend.
pub struct CloudHypervisorBackend { /* config, counter: AtomicU64 */ }

impl CloudHypervisorBackend {
    pub fn new(config: CloudHypervisorConfig) -> Self;
}

#[async_trait]
impl pw_pathways::VmBackend for CloudHypervisorBackend {
    fn name(&self) -> &str;                                  // "cloud-hypervisor"
    fn capabilities(&self) -> Capabilities;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    async fn start(&self, handle: &VmHandle) -> Result<()>;
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
}
```

The per-VM handle is a private `ChHandle { id, socket, pid }` serialized to JSON
inside the opaque `VmHandle` (`encode` → `Error::internal` on failure; `decode` →
`Error::bad_parameter`). The backend holds an `AtomicU64` counter that yields
`id = ch-{n}` and `socket = {run_dir}/ch-{n}.sock`.

## Architecture & Implementation

The whole adapter is a single `lib.rs`. Unlike Firecracker, it inlines its own
minimal HTTP client rather than splitting it into modules.

### REST over a per-VM Unix socket (`ch_put`)

A single free function `ch_put(socket, path, body) -> Result<bool>` is the
control primitive. It connects a `tokio::net::UnixStream`, writes a fixed `PUT`
head (`Host: localhost`, `Content-Type: application/json`, explicit
`Content-Length`, `Connection: close`), writes the body if non-empty, flushes,
and `read_to_end`s the response. It returns `true` iff the status line starts
with `HTTP/1.1 2` / `HTTP/1.0 2`. Socket/IO errors map to `Error::unavailable`.
Empty-body `PUT`s (`vm.boot`, `vm.ping`, `vm.shutdown`) are how Cloud Hypervisor
models parameterless actions.

### `provision` — one create call

1. Reject `ImageSource::Oci` with `Error::bad_parameter` — Cloud Hypervisor needs
   a kernel + rootfs; extract `(kernel, rootfs)`.
2. `counter.fetch_add` → `n`; `id = ch-{n}`, `socket = {run_dir}/ch-{n}.sock`;
   remove any stale socket file.
3. Spawn `cloud-hypervisor --api-socket <socket>`; spawn failure →
   `Error::unavailable`. Capture `pid` (0 if unavailable). **`drop(child)` — not
   `mem::forget`:** tokio does not kill on drop, so dropping detaches the running
   VM while teardown later reaps it by pid.
4. Wait for the API socket to appear (up to 50 × 20 ms polling
   `tokio::fs::metadata`).
5. Build the **full VM config** as one JSON object and `PUT /api/v1/vm.create`:
   `cpus` (`boot_vcpus`/`max_vcpus` both `spec.vcpus.max(1)`), `memory.size`
   (`spec.mem_mib.max(128)` MiB converted to bytes), `payload`
   (`kernel` + `cmdline: "console=ttyS0 reboot=k panic=1"`), `disks: [{path:
   rootfs}]`, and `net: [{tap: "ch{n}tap"}]`. If `vm.create` returns non-2xx,
   `kill_pid` and return `Error::unavailable("cloud-hypervisor vm.create
   failed")`.
6. Encode and return the `ChHandle`.

Note: networking here is expressed inside the VM config (`net: [{tap: ...}]`);
the adapter does not itself create the tap device (it assumes the named tap
exists), unlike the Firecracker adapter which provisions the tap via `ip`.

### `start`, `wait_ready`, `status`

- `start` — `PUT /api/v1/vm.boot` with an empty body; 2xx → `Ok(())`, else
  `Error::unavailable("cloud-hypervisor vm.boot failed")`.
- `wait_ready` — polls liveness only. Each loop: dead pid →
  `Error::unavailable("cloud-hypervisor process exited")`; else `PUT
  /api/v1/vm.ping` (empty body, `.unwrap_or(false)` so a transient failure just
  retries) returning 2xx → `Ok(())`; on `deadline` →
  `Error::unavailable("cloud-hypervisor readiness deadline")`; otherwise sleep
  100 ms.
- `status` — decodes the handle and reports `Ready` if the pid is alive, else
  `Failed`. (It does not re-probe the API; pid liveness is the signal.)

`pid_alive` uses `kill -0 <pid>` (pid 0 is not alive); `kill_pid` sends
`kill -TERM <pid>` best-effort.

### `connect_info`

Returns `ConnectInfo { tunnel_key: "pathway/{id}" }`, the orchestrator's
correlation key — identical in shape to the other adapters.

### `destroy` — idempotent teardown

Best-effort and error-ignoring: `PUT /api/v1/vm.shutdown` (graceful), then
`kill_pid(pid)`, then remove the socket file, then `Ok(())`. Repeat destroys and
destroys of a never-fully-provisioned handle both succeed (the conformance
idempotency check).

### Capabilities

```rust
Capabilities {
    image_kinds: vec![ImageKind::KernelRootfs],
    network_modes: vec![NetworkMode::Tap],
    max_vcpus: 254,
    max_mem_mib: 524_288,          // 512 GiB
    max_disk_mib: 2_097_152,       // 2 TiB
    supports_restricted_egress: true,
    supports_snapshot: true,       // Cloud Hypervisor supports snapshot/restore
}
```

The notable differences from Firecracker are the larger ceilings (254 vCPUs,
512 GiB RAM, 2 TiB disk) and `supports_snapshot: true` (asserted by the unit
test). Image kind and network mode are the same (`KernelRootfs` + `Tap`), so an
OCI spec is rejected at validation.

## Key Design Decisions & Rationale

- **Mirror the Firecracker shape on purpose.** Cloud Hypervisor's REST-over-Unix
  API is close enough to Firecracker's that reusing the same backend shape
  (spawn → REST-configure → boot → reap-by-pid) keeps the adapter small and
  proves the `VmBackend` abstraction generalizes across similar hypervisors with
  no orchestrator changes.
- **One `vm.create` body vs. many PUTs.** Cloud Hypervisor accepts the whole VM
  config in a single call, so the adapter builds one JSON object rather than the
  Firecracker-style sequence of per-resource PUTs.
- **`drop(child)`, not `mem::forget`.** Same rationale as Firecracker: detach the
  running VM cleanly without leaking the `Child`; reap by pid in `destroy`.
- **Liveness-only readiness/status via pid + `vm.ping`.** Keeps the contract
  narrow and uniform; application/tunnel readiness is the orchestrator's job.
- **Idempotent best-effort destroy.** Graceful `vm.shutdown` then forceful pid
  kill, all errors ignored, satisfies the conformance idempotency requirement.

## Dependencies

### Internal (pw-*)

- `pw-errs` — `Error`/`Result` (`unavailable`, `bad_parameter`, `internal`).
- `pw-pathways` — `VmBackend` and its types (`Capabilities`, `ComputeStatus`,
  `ConnectInfo`, `ImageKind`, `ImageSource`, `NetworkMode`, `PathwaySpec`,
  `VmHandle`) plus `run_conformance`.

### External

- `async-trait` — the `#[async_trait]` impl.
- `serde` / `serde_json` — `ChHandle` (de)serialization and the `vm.create` JSON
  body via `serde_json::json!`.
- `tokio` — `process::Command`, `net::UnixStream`, `io::{AsyncReadExt,
  AsyncWriteExt}`, `fs`, `time::sleep`.
- `std::process::Command` (sync) for the `kill -0` liveness probe.

## Testing

Unit test in `lib.rs` (`#[cfg(test)]`, `#![allow(clippy::unwrap_used,
clippy::expect_used)]`):

- `capabilities_and_handle` — asserts `name() == "cloud-hypervisor"`, the
  capabilities contain `ImageKind::KernelRootfs`, `supports_snapshot` is `true`,
  and that `ChHandle` round-trips through `encode`/`decode` preserving `pid`.

Env-gated live conformance:

- `ch_conformance_gated` (`#[tokio::test]`) — skips with a notice unless
  `PATHWAYS_CH_TEST=1`; otherwise constructs the backend and runs
  `pw_pathways::run_conformance` (full lifecycle roundtrip + destroy idempotency
  + capability consistency) against a real Cloud Hypervisor (needs the binary and
  KVM).

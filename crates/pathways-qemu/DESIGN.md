# pw-pathways-qemu — Design

## Purpose

`pw-pathways-qemu` is a **Should-tier** `VmBackend` adapter (specs/pathways
§3.12; Requirement 14) that drives a [QEMU](https://www.qemu.org/) system VM. It
is a real, working adapter. Unlike the Firecracker and Cloud Hypervisor backends
(which configure the guest over an HTTP REST API), QEMU is **configured entirely
through launch arguments** and controlled over **QMP** (the QEMU Machine
Protocol), a line-delimited JSON control channel exposed on a Unix socket.

The adapter compiles everywhere and runs on Linux with KVM. It implements the
`pw_pathways::VmBackend` contract and passes `pw_pathways::run_conformance`, so it
slots into the orchestrator registry with no core changes. Live conformance is
env-gated behind `PATHWAYS_QEMU_TEST=1`.

Crate lints: `#![forbid(unsafe_code)]` and
`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`.

## Public API

```rust
/// Static configuration for the QEMU backend.
#[derive(Debug, Clone)]
pub struct QemuConfig {
    /// QEMU system binary (e.g. `qemu-system-x86_64`).
    pub binary: String,     // default "qemu-system-x86_64"
    pub run_dir: String,    // default "/run/pathways-qemu"
}

impl Default for QemuConfig { fn default() -> Self; }

/// The QEMU backend.
pub struct QemuBackend { /* config, counter: AtomicU64 */ }

impl QemuBackend {
    pub fn new(config: QemuConfig) -> Self;
}

#[async_trait]
impl pw_pathways::VmBackend for QemuBackend {
    fn name(&self) -> &str;                                  // "qemu"
    fn capabilities(&self) -> Capabilities;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    async fn start(&self, handle: &VmHandle) -> Result<()>;
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
}
```

### Handle encoding

QEMU uses a **plain pipe-delimited string** handle rather than JSON (the
state is just three scalars):

```rust
fn encode_handle(id: &str, socket: &str, pid: u32) -> VmHandle;        // "{id}|{socket}|{pid}"
fn decode_handle(h: &VmHandle) -> Result<(String, String, u32)>;       // splitn(3, '|')
```

`decode_handle` `splitn(3, '|')`s the string; a non-3-part value →
`Error::bad_parameter("malformed qemu handle")`, and a non-numeric pid falls back
to `0`. The backend holds an `AtomicU64` counter yielding `id = qemu-{n}` and a
QMP `socket = {run_dir}/qemu-{n}.qmp`.

## Architecture & Implementation

Single-file `lib.rs`.

### QMP control channel (`qmp`)

The control primitive is `qmp(socket, command) -> Result<String>`. QMP is a
line-delimited JSON protocol that begins with a greeting and requires a
capabilities handshake before any command. The helper:

1. Connects a `tokio::net::UnixStream` and splits it into read/write halves; the
   read half is wrapped in a `BufReader` line reader.
2. Reads (and discards) the **greeting** line.
3. Writes `{"execute":"qmp_capabilities"}\n` to **negotiate**, then reads (and
   discards) the ack line.
4. Writes `{command}\n` and returns the next reply **line** verbatim.

Connect/write failures map to `Error::unavailable`; a missing reply →
`Error::unavailable("qmp: no reply")`. Each call opens a fresh QMP session
(connect → handshake → one command), which is simple and stateless at the cost of
re-handshaking per command.

### `provision` — configure via launch args, start paused

1. Reject `ImageSource::Oci` with `Error::bad_parameter`; extract
   `(kernel, rootfs)`.
2. `counter.fetch_add` → `n`; `id = qemu-{n}`, `socket =
   {run_dir}/qemu-{n}.qmp`; remove any stale socket file.
3. Spawn the `qemu-system-*` binary with the full VM described in args:
   `-machine accel=kvm`, `-smp <vcpus.max(1)>`, `-m <mem_mib.max(128)>`,
   `-kernel <kernel>`, `-drive file=<rootfs>,if=virtio,format=raw`,
   `-append "console=ttyS0 reboot=k panic=1"`,
   `-netdev tap,id=net0,ifname=qemu{n}tap,script=no,downscript=no`,
   `-device virtio-net,netdev=net0`,
   `-qmp unix:<socket>,server,nowait`, `-nographic`, and **`-S`**. `-S` starts
   the VM **paused** so that `start` (a QMP `cont`) is what actually boots it.
   Spawn failure → `Error::unavailable`.
4. Capture `pid` (0 if unavailable) and **`drop(child)` — not `mem::forget`:**
   tokio does not kill on drop, so dropping detaches the running QEMU process;
   teardown reaps it by pid.
5. Wait for the QMP socket to appear (up to 50 × 20 ms polling
   `tokio::fs::metadata`).
6. Return `encode_handle(id, socket, pid)`.

As with Cloud Hypervisor, the named tap (`qemu{n}tap`) is assumed to exist; this
adapter does not create it.

### `start`, `wait_ready`, `status`

- `start` — `qmp(socket, {"execute":"cont"})` to un-pause the `-S`-started VM. If
  the reply `contains("error")` → `Error::unavailable(...)`, else `Ok(())`.
- `wait_ready` — liveness loop: dead pid →
  `Error::unavailable("qemu process exited")`; else `qmp(socket,
  {"execute":"query-status"})` and, if the reply `contains("\"running\"")`,
  `Ok(())`; on `deadline` → `Error::unavailable("qemu readiness deadline")`;
  otherwise sleep 100 ms. A failed QMP call inside the loop is swallowed (`if let
  Ok(reply)`) and simply retried.
- `status` — reports `Ready` if the pid is alive, else `Failed` (pid liveness is
  the signal; no QMP re-probe).

`pid_alive` uses `kill -0`; `kill_pid` sends `kill -TERM` best-effort.

### `connect_info`

`ConnectInfo { tunnel_key: "pathway/{id}" }` — same shape as the other adapters.

### `destroy` — idempotent teardown

Best-effort, error-ignoring: `qmp(socket, {"execute":"quit"})` (graceful QMP
shutdown), then `kill_pid(pid)`, then remove the socket file, then `Ok(())`.
Repeat/unknown-handle destroys both succeed.

### Capabilities

```rust
Capabilities {
    image_kinds: vec![ImageKind::KernelRootfs],
    network_modes: vec![NetworkMode::Tap, NetworkMode::UserMode],   // QEMU adds user-mode networking
    max_vcpus: 255,
    max_mem_mib: 1_048_576,        // 1 TiB
    max_disk_mib: 8_388_608,       // 8 TiB
    supports_restricted_egress: true,
    supports_snapshot: true,
}
```

QEMU advertises the **largest** ceilings of the kernel+rootfs backends and is the
only one to declare **`NetworkMode::UserMode`** in addition to `Tap` (asserted by
the unit test) — QEMU's built-in SLIRP user-mode networking needs no host tap.
`supports_snapshot` is `true`.

## Key Design Decisions & Rationale

- **QMP instead of REST.** QEMU has no REST API; QMP is its native control
  protocol. The adapter speaks the minimal QMP dance (greeting → `qmp_capabilities`
  → command) over a Unix socket, keeping a uniform "control over a per-VM Unix
  socket" story across all hypervisor adapters even though the wire protocol
  differs.
- **Configure via launch args, boot via `cont`.** QEMU is fully described on the
  command line, so `provision` is "spawn with the right flags". Starting paused
  with `-S` cleanly separates `provision` (materialize) from `start` (boot) to
  match the `VmBackend` lifecycle, with `start` issuing a single `cont`.
- **`drop(child)`, not `mem::forget`.** Detach the running QEMU without leaking
  the `Child`; reap by pid in `destroy`.
- **String handle, not JSON.** Three scalars (`id|socket|pid`) need no structured
  serialization; a pipe-joined string is the lightest encoding and still opaque
  to the orchestrator.
- **Substring-matched QMP replies.** Rather than parse QMP JSON, the adapter
  checks for `"error"` / `"running"` substrings — sufficient for the few
  decisions it makes and avoiding a parser dependency on the reply path.
- **Idempotent best-effort destroy.** Graceful `quit` then forceful kill, errors
  ignored — satisfies conformance idempotency.

## Dependencies

### Internal (pw-*)

- `pw-errs` — `Error`/`Result`.
- `pw-pathways` — `VmBackend` and its types plus `run_conformance`.

### External

- `async-trait` — the `#[async_trait]` impl.
- `tokio` — `process::Command`, `net::UnixStream` (split into halves),
  `io::{AsyncBufReadExt, AsyncWriteExt, BufReader}` for line-delimited QMP, `fs`,
  `time::sleep`.
- `std::process::Command` (sync) for the `kill -0` liveness probe.

This adapter notably does **not** use `serde_json` (QMP commands are short
hand-written JSON literals and replies are substring-matched) nor any networking
helper crate.

## Testing

Unit test in `lib.rs` (`#[cfg(test)]`, `#![allow(clippy::unwrap_used,
clippy::expect_used)]`):

- `capabilities_and_handle` — asserts `name() == "qemu"`, that the network modes
  include `NetworkMode::UserMode`, and that `encode_handle`/`decode_handle`
  round-trip `id`/`socket`/`pid`.

Env-gated live conformance:

- `qemu_conformance_gated` (`#[tokio::test]`) — skips with a notice unless
  `PATHWAYS_QEMU_TEST=1`; otherwise constructs the backend and runs
  `pw_pathways::run_conformance` (lifecycle roundtrip + destroy idempotency +
  capability consistency) against real QEMU (needs the `qemu-system-*` binary and
  KVM).

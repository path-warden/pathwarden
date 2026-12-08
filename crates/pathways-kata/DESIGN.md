# pw-pathways-kata — Design

## Purpose

`pw-pathways-kata` is a **Should-tier** `VmBackend` adapter (specs/pathways
§3.12; Requirement 14) that runs an **OCI image inside a lightweight VM** via
[Kata Containers](https://katacontainers.io/). Where the Firecracker, Cloud
Hypervisor, and QEMU adapters boot a kernel + rootfs and talk to a hypervisor
control socket, Kata sits behind containerd: this adapter drives the containerd
client `ctr` with the Kata runtime (`io.containerd.kata.v2`), which transparently
launches each OCI container inside its own microVM.

The key architectural point Kata demonstrates is **capability heterogeneity**: it
consumes an `ImageSource::Oci` (not a kernel+rootfs), so its `Capabilities`
declare `ImageKind::Oci`. This proves the orchestrator validates each backend's
distinct capability set with no core changes — a kernel+rootfs spec is rejected
by Kata, and an OCI spec is rejected by the other three, all via the same
spec-vs-capabilities validation.

The adapter compiles everywhere and runs on Linux with containerd + Kata
installed. It implements `pw_pathways::VmBackend` and passes
`pw_pathways::run_conformance`. Live conformance is env-gated behind
`PATHWAYS_KATA_TEST=1`.

Crate lints: `#![forbid(unsafe_code)]` and
`#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]`.

## Public API

```rust
/// Static configuration for the Kata backend.
#[derive(Debug, Clone)]
pub struct KataConfig {
    /// The containerd client binary.
    pub ctr: String,        // default "ctr"
    /// The Kata runtime name.
    pub runtime: String,    // default "io.containerd.kata.v2"
}

impl Default for KataConfig { fn default() -> Self; }

/// The Kata backend. The handle is the containerd container id.
pub struct KataBackend { /* config, counter: AtomicU64 */ }

impl KataBackend {
    pub fn new(config: KataConfig) -> Self;
}

#[async_trait]
impl pw_pathways::VmBackend for KataBackend {
    fn name(&self) -> &str;                                  // "kata"
    fn capabilities(&self) -> Capabilities;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;
    async fn start(&self, handle: &VmHandle) -> Result<()>;
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>;
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;
}
```

The handle is simply the **containerd container id** wrapped in `VmHandle`
(`VmHandle::new(id)`); there is no JSON or pipe encoding because the id is the
only state. The backend's `AtomicU64` counter yields `id = kata-{n}`.

## Architecture & Implementation

Single-file `lib.rs`. Unlike the hypervisor adapters, Kata holds no Unix socket
and spawns no long-lived child of its own — every operation shells out to `ctr`
and parses its output.

### The `ctr` primitive

A private method `KataBackend::ctr(&self, args: &[&str]) -> Result<String>` runs
`Command::new(self.config.ctr).args(args).output()` and, on a successful exit,
returns stdout as a `String`; a spawn error or non-zero exit maps to
`Error::unavailable` carrying the joined args and stderr. Every lifecycle method
is composed from `ctr` invocations and substring checks on their output.

### `provision` — pull then run-detached

1. Require `ImageSource::Oci(img)` — a `KernelRootfs` spec →
   `Error::bad_parameter("kata requires an OCI image")`.
2. `counter.fetch_add` → `n`; `id = kata-{n}`.
3. `ctr images pull <image>` to fetch the image.
4. `ctr run --runtime io.containerd.kata.v2 -d <image> <id>` to create and
   detach-run the container under the Kata runtime. (`ctr run -d` both creates
   and starts the task, so there is no separate "create-but-don't-boot" step here
   — `start` becomes a confirmation.)
5. Return `VmHandle::new(id)`.

Because the work is delegated to containerd, there is no process to detach via
`drop(child)`/`mem::forget` and no host tap to manage — containerd + the Kata
runtime own the microVM and its networking.

### `start`, `wait_ready`, `status`

- `start` — since `ctr run -d` already started the task, `start` is a
  confirmation: it runs `ctr task ls` and returns `Ok(())` iff the output
  `contains` the handle id, else `Error::unavailable("kata task not found after
  run")`.
- `wait_ready` — loop: `ctr task ls`; if the output contains both the id **and**
  the literal `"RUNNING"` → `Ok(())`; on `deadline` →
  `Error::unavailable("kata readiness deadline")`; otherwise sleep **150 ms** (a
  touch slower than the hypervisor adapters' 100 ms, reflecting the
  container-task settle time). A failed `ctr` call is swallowed and retried.
- `status` — `ctr task ls`; id + `"RUNNING"` present → `ComputeStatus::Ready`,
  otherwise `ComputeStatus::Failed` (including the error case).

### `connect_info`

`ConnectInfo { tunnel_key: "pathway/{id}" }`, the same correlation-key shape as
every other adapter.

### `destroy` — idempotent teardown

Best-effort and error-ignoring (so "not found" is success): `ctr task kill -s
SIGKILL <id>`, then `ctr task rm <id>`, then `ctr container rm <id>`, then
`Ok(())`. The three-step kill→remove-task→remove-container sequence fully reclaims
the container; ignoring errors makes repeat or partial-provision teardown safe
(the conformance idempotency check).

### Capabilities

```rust
Capabilities {
    image_kinds: vec![ImageKind::Oci],          // the distinguishing choice — OCI, not KernelRootfs
    network_modes: vec![NetworkMode::Tap],       // CNI/tap networking via containerd
    max_vcpus: 64,
    max_mem_mib: 262_144,                         // 256 GiB
    max_disk_mib: 1_048_576,                      // 1 TiB
    supports_restricted_egress: true,
    supports_snapshot: false,
}
```

`ImageKind::Oci` (and the *absence* of `KernelRootfs`, both asserted by the unit
test) is the load-bearing difference: it forces an OCI spec and rejects
kernel+rootfs specs, exercising the orchestrator's per-backend capability
validation. `supports_snapshot` is `false`.

## Key Design Decisions & Rationale

- **Drive containerd, not a hypervisor directly.** Kata's value is running
  ordinary OCI images in microVMs; the natural integration point is containerd's
  `ctr` with the Kata runtime, so the adapter is a thin wrapper over `ctr`
  invocations rather than a socket protocol client.
- **OCI capability set demonstrates heterogeneity.** Declaring `ImageKind::Oci`
  (vs. the other three backends' `KernelRootfs`) is intentional: it shows the
  orchestrator validating distinct capability sets with no core changes, the
  whole point of the `VmBackend` abstraction.
- **Container id as the whole handle.** containerd already owns the lifecycle
  state, so the adapter's handle is just the id — no socket, pid, or JSON to
  carry.
- **`ctr run -d` collapses provision+start.** Since detached run both creates and
  starts the task, `start`/`wait_ready` become confirmations over `ctr task ls`
  output rather than separate boot actions, keeping the adapter faithful to how
  containerd actually behaves.
- **Idempotent best-effort destroy.** kill → task rm → container rm with all
  errors ignored treats "already gone" as success, satisfying conformance
  idempotency without a process to reap by pid.

## Dependencies

### Internal (pw-*)

- `pw-errs` — `Error`/`Result` (`unavailable`, `bad_parameter`).
- `pw-pathways` — `VmBackend` and its types (`Capabilities`, `ComputeStatus`,
  `ConnectInfo`, `ImageKind`, `ImageSource`, `NetworkMode`, `PathwaySpec`,
  `VmHandle`) plus `run_conformance`.

### External

- `async-trait` — the `#[async_trait]` impl.
- `tokio` — `process::Command` (the async `ctr` shell-outs via `.output()`) and
  `time::sleep`.

This is the **leanest** of the four adapters: no Unix-socket client, no
`serde_json`, no networking helper — just `ctr` shell-outs and string matching.

## Testing

Unit test in `lib.rs` (`#[cfg(test)]`, `#![allow(clippy::unwrap_used,
clippy::expect_used)]`):

- `declares_oci_image_kind` — asserts `name() == "kata"`, that the capabilities
  contain `ImageKind::Oci`, and crucially that they do **not** contain
  `ImageKind::KernelRootfs` — locking in the distinguishing capability set.

Env-gated live conformance:

- `kata_conformance_gated` (`#[tokio::test]`) — skips with a notice unless
  `PATHWAYS_KATA_TEST=1`; otherwise constructs the backend and runs
  `pw_pathways::run_conformance` (lifecycle roundtrip + destroy idempotency +
  capability consistency) against real Kata (needs containerd + the Kata runtime
  installed).

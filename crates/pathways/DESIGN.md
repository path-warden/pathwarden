# pw-pathways — Design

## Purpose

`pw-pathways` is the **backend-agnostic core** of pathwarden's Pathways feature —
the ephemeral-compute orchestrator that provisions short-lived, single-owner,
network-isolated runtimes (microVMs / sandboxes). This crate owns the *contracts*,
not the orchestration: the request and capability types every backend speaks, the
compute-status state machine, the `VmBackend` trait that generalizes over every VM
system (mock, Firecracker, Cloud Hypervisor, QEMU, Kata, remote), the in-process
`MockBackend` for CI, the shared `run_conformance` suite every adapter must pass,
and the `Delegator` seam for minting a Pathway's short-lived identity.

The core shares backend authority checks and detached artifact verification without
depending on the orchestrator service or the CA. Qualification loading performs bounded,
protected metadata-file reads; provisioning, host filesystem access, and networking belong
to the adapters and services.

Crate lints: `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used,
clippy::expect_used, clippy::panic)]` — every fallible path returns
`pw_errs::Result`, including the mock's internal mutex locking.

## Public API

Re-exported from `lib.rs`:

```rust
pub use backend::{BackendRegistry, Placement, ReservationUsage, VmBackend, host_usage_key};
pub use conformance::run_conformance;
pub use delegate::{DelegatedCreds, Delegator};
pub use mock::{MockBackend, MockControls};
pub use qualification::{
    CapabilityProfile, ProbeResult, ProfileFiles, QualificationInputs, QualificationRecord,
    QualifiedProfile, QualifiedRuntime, RuntimeMeasurement, Topology,
};
pub use spec::{
    Capabilities, ConnectInfo, EgressMode, EgressPolicy, ImageKind, ImageSource,
    InjectedIdentity, NetworkMode, PathwaySpec, VmHandle,
};
pub use status::{can_transition, ComputeStatus};
```

### `spec` — request types and capability validation

`PathwaySpec` carries requested runtime resources; released provisioning additionally receives
an admitted `Placement` and audit release. `Capabilities` declares backend support. `validate_against` rejects
unsupported requests before provisioning. Capability declarations are not production
qualification evidence; the independent qualification gate is described below.

```rust
pub enum ImageSource {
    KernelRootfs { kernel: String, rootfs: String }, // microVMs (Firecracker, Cloud Hypervisor, QEMU)
    Oci(String),                                      // OCI image ref (Kata and similar)
}
impl ImageSource {
    pub fn kind(&self) -> ImageKind;                  // capability classification of this source
}

pub enum ImageKind { KernelRootfs, Oci }              // Copy classification used for capability matching

pub enum NetworkMode { Tap, Vsock, UserMode, InMemory } // host tap / vsock / slirp / mock-only in-memory pipe

pub enum EgressMode { Restricted, Unrestricted }      // allow-list only, or open egress

pub struct EgressPolicy {
    pub mode: EgressMode,
    #[serde(default)] pub allowed: Vec<String>,       // FQDNs/CIDRs; meaningful only when Restricted
}
impl EgressPolicy {
    pub fn unrestricted() -> Self;                    // open, empty allow-list
    pub fn restricted(allowed: Vec<String>) -> Self;
}

pub struct InjectedIdentity {                         // short-lived delegated identity + tunnel coords
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
    pub proxy_addr: String,
    pub proxy_sni: String,
    pub pathway_id: String,
    pub operation_id: String,
    pub generation: String,
}

pub struct PathwaySpec {
    pub backend: String,                              // backend name, resolved via the registry
    pub image: ImageSource,
    pub vcpus: u32,
    pub mem_mib: u32,
    pub disk_mib: u32,
    pub network: NetworkMode,
    pub egress: EgressPolicy,
    #[serde(default)] pub labels: BTreeMap<String, String>,
    pub ttl_secs: u64,
    #[serde(default)] pub identity: Option<InjectedIdentity>, // orchestrator-overwritten; see below
}
impl PathwaySpec {
    pub fn validate_against(&self, caps: &Capabilities) -> pw_errs::Result<()>;
}

pub struct Capabilities {
    pub image_kinds: Vec<ImageKind>,
    pub network_modes: Vec<NetworkMode>,
    pub max_vcpus: u32,                               // 0 == no ceiling
    pub max_mem_mib: u32,                             // 0 == no ceiling
    pub max_disk_mib: u32,                            // 0 == no ceiling
    pub supports_restricted_egress: bool,
    pub supports_snapshot: bool,
}

pub struct ConnectInfo { pub tunnel_key: String }    // RelayPool key the in-VM agent registers under

pub struct VmHandle(pub String);                      // opaque, serializable backend handle
impl VmHandle {
    pub fn new(s: impl Into<String>) -> Self;
    pub fn as_str(&self) -> &str;
}
```

Note the `identity` field's serde shape: it is `Option<InjectedIdentity>` with
`#[serde(default)]` (**not** `#[serde(skip)]`) — it *must* serialize, because it
crosses the wire to a remote host agent inside `HostCommand::Provision`. API
safety does **not** rely on serde here: the orchestrator (`Orchestrator::create`,
in the service crate) *unconditionally overwrites* this field with a freshly
minted identity before provisioning, so any value supplied in an API request body
is discarded and has no effect.

### `status` — the compute-status state machine

```rust
pub enum ComputeStatus {
    Pending,        // record created; provisioning not started
    Provisioning,   // backend is materializing the runtime
    Ready,          // up and reachable through its tunnel
    Terminating,    // teardown in progress
    Terminated,     // teardown complete (terminal)
    Failed,         // unrecoverable failure (may still go Terminating for cleanup)
}
impl ComputeStatus {
    pub fn is_terminal(self) -> bool;  // true only for Terminated
    pub fn is_live(self) -> bool;      // Pending | Provisioning | Ready | Terminating
}

pub fn can_transition(from: ComputeStatus, to: ComputeStatus) -> bool;
```

### `backend` — the `VmBackend` trait and registry

```rust
#[async_trait]
pub trait VmBackend: Send + Sync {
    fn name(&self) -> &str;                                    // stable name for lookup + audit
    fn capabilities(&self) -> Capabilities;
    async fn qualification(&self, spec: &PathwaySpec) -> Result<Option<QualifiedRuntime>>;
    async fn placements(&self, spec: &PathwaySpec) -> Result<Vec<Placement>>;
    async fn provision(&self, spec: &PathwaySpec) -> Result<VmHandle>;       // materialize, maybe not boot
    async fn start(&self, handle: &VmHandle) -> Result<()>;                  // boot
    async fn wait_ready(&self, handle: &VmHandle, deadline: Instant) -> Result<()>; // block until boot-ready
    async fn connect_info(&self, handle: &VmHandle) -> Result<ConnectInfo>;
    async fn status(&self, handle: &VmHandle) -> Result<ComputeStatus>;
    async fn destroy(&self, handle: &VmHandle) -> Result<()>;                // MUST be idempotent
}

#[derive(Default, Clone)]
pub struct BackendRegistry { /* HashMap<String, Arc<dyn VmBackend>> */ }
impl BackendRegistry {
    pub fn new() -> Self;
    pub fn register(&mut self, backend: Arc<dyn VmBackend>);   // keyed by backend.name()
    pub fn get(&self, name: &str) -> Result<Arc<dyn VmBackend>>; // unknown -> BadParameter
    pub fn contains(&self, name: &str) -> bool;
    pub fn names(&self) -> Vec<String>;                        // sorted, deterministic
}
```

`Placement` carries `host_id`, concurrent-Pathway `capacity` (zero is unbounded), and
durable registration `checks`. The local default is an unbounded backend-local placement;
remote adapters resolve eligible, revision-bound registrations. Placement enumeration never
reserves capacity. The service atomically admits that placement with its Pending record,
operation journal and `ReservationUsage` (Pathways, vCPUs, memory MiB, disk MiB).

Production calls use `provision_released(spec, placement, release, audit)` and the
corresponding released start/readiness/connection/status hooks. Their runtime-scope hash
binds exact arguments and release identity; provision also binds placement and injected
credentials. Raw hooks exist for adapter implementation and conformance, not as an
unaudited production admission path. The service owns reservation release after destroy
acknowledgement; neither placement listing nor a remote IO failure releases quota.

### `qualification` — signed evidence and live runtime authority

`CapabilityProfile` version 1 binds a profile ID/revision, bounded capabilities, host labels,
policy revision, catalog root, topology, and artifact digests. The qualified topology is
Firecracker over authenticated remote transport, TAP networking, restricted egress, a real
tunnel, two TAPs in an isolated namespace, and IPv4/IPv6 TCP/UDP coverage. Images are catalog
identities (`sha256:<digest>`), not caller-selected kernel or rootfs paths.

`QualifiedProfile::load(ProfileFiles, QualificationInputs)` verifies the exact profile bytes,
a versioned `QualificationRecord`, and its detached ES256 artifact signature against the
operator's trusted public key. Inputs bind the running control-plane executable and effective
configuration digests. The record binds host identity/generation, measured host labels,
kernel/runtime versions, guest privilege, topology, policy, and all catalog, image, agent,
runtime, and trust digests. Every `REQUIRED_PROBES` entry must occur exactly once, pass, and
carry an evidence digest. Missing, duplicate, failed, stale, mismatched, or malformed evidence
is rejected; loader tests and mock conformance are not qualification evidence.

All four authority files and their ancestors must be root/current-user owned and not
group/world writable. Descriptor-relative no-follow opens reject symlinks, nonregular files,
unsafe ancestors, noncanonical paths, and files larger than 1 MiB. Catalog metadata is
validated without opening host catalog paths on the control plane.

`VmBackend::qualification` defaults to unsupported (`None`), not a successful attestation.
Production requires a `QualifiedRuntime` with an exactly matching measurement, unexpired
runtime and record, and nonempty live `AdmissionChecks`. The returned checks retain authority
continuity and revision predicates for the orchestrator's pre-effect admission watermark.
Authenticated host measurement and real-host probe execution are separate integration
boundaries; merely loading signed files never makes a backend production-ready.

### `mock` — the in-process backend

```rust
#[derive(Debug, Clone, Copy, Default)]
pub struct MockControls {
    pub fail_provision: bool,   // provision returns an error
    pub fail_destroy: bool,     // destroy returns an error
    pub ready_delay: Duration,  // delay before Ready; set large to force a wait_ready timeout
}

pub struct MockBackend { /* name, controls, Mutex<Inner>, AtomicU64 counter */ }
impl MockBackend {
    pub fn new(name: impl Into<String>) -> Self;                            // no faults
    pub fn with_controls(name: impl Into<String>, controls: MockControls) -> Self;
    pub fn take_endpoint(&self, handle: &VmHandle) -> Option<DuplexStream>; // client side of the in-memory pipe
}
impl VmBackend for MockBackend { /* ... */ }
```

### `conformance` — the shared backend test suite

```rust
pub async fn run_conformance(b: &dyn VmBackend) -> Result<()>;
```

### `delegate` — the delegated-identity seam

```rust
pub struct DelegatedCreds {     // mirrors pw_ca::CertPair without the heavy CA dependency
    pub cert_pem: String,
    pub key_pem: String,
    pub ca_pem: String,
}

#[async_trait]
pub trait Delegator: Send + Sync {
    async fn delegate(
        &self,
        owner: &AuthContext,     // possession-backed source, not caller-supplied claims
        roles: Vec<String>,      // constrained by the shared credential authority
        pathway_id: &str,
        ttl: Duration,
        operation_id: &str,
        checks: Vec<pw_backend::Condition>,
    ) -> Result<DelegatedCreds>;
}
```

## Architecture & Implementation

### `spec` — capability validation, fail-closed

The capability model is intentionally an enum-and-ceiling shape rather than free
text. `ImageSource` is an enum because different VM systems take different image
shapes (a microVM kernel+rootfs vs. an OCI reference), and `ImageSource::kind()`
collapses it to an `ImageKind` for matching against `Capabilities::image_kinds`.

`PathwaySpec::validate_against(caps)` is the capability gate the orchestrator calls
before provisioning, in addition to admission authority. It returns `Err(Error::bad_parameter(..))` on
the **first** violation, checking in order: image kind supported, network mode
supported, vcpus / mem / disk under their ceilings, and restricted egress only
when the backend can enforce it. The resource ceilings treat `0` as "no ceiling"
for that dimension (`caps.max_* != 0 && self.* > caps.max_*`), and the comparison
is `>` so a request *equal* to the ceiling is allowed (a boundary the tests pin
explicitly). Restricted egress is rejected unless `caps.supports_restricted_egress`.

`VmHandle` is a newtype over `String`: opaque to the core, each backend encodes its
own locator inside it, and the orchestrator persists it to reconcile after a
restart. `ConnectInfo` is descriptive rather than dialable — access is always via
the reverse tunnel, so it reports the `RelayPool` tunnel key (e.g. `pathway/<id>`)
the in-VM agent registers under, not an address.

### `status` — a pure, exhaustively-tested edge set

The lifecycle is a small state machine kept in one **pure function**,
`can_transition(from, to)`, which `match`es the allowed `(from, to)` pairs. The
nine valid edges are:

| From | To | Meaning |
|---|---|---|
| `Pending` | `Provisioning` | provisioning starts |
| `Pending` | `Failed` | failed before provisioning |
| `Provisioning` | `Ready` | runtime came up |
| `Provisioning` | `Failed` | provisioning failed |
| `Ready` | `Terminating` | normal teardown |
| `Ready` | `Failed` | runtime failed while live |
| `Terminating` | `Terminated` | teardown finished |
| `Terminating` | `Failed` | teardown failed |
| `Failed` | `Terminating` | retry cleanup of a failed runtime |

Self-transitions are not in the set and are therefore rejected. `Terminated` is
the only terminal state and has **no** successors. `is_terminal()` is true only
for `Terminated`; `is_live()` covers the four non-terminal, non-failed states the
orchestrator may still have a runtime to reach or reap. The orchestrator consults
`can_transition` and refuses an invalid transition *without mutating the record*.

### `backend` — the generalization seam

`VmBackend` is the one contract the orchestration core drives every VM system
through, so local and remote backends are indistinguishable to the core. Every
method is `async` and returns `Result`; implementations never panic. The lifecycle
verbs are deliberately granular — `provision` (materialize, not necessarily boot),
`start` (boot), `wait_ready` (block until process/boot-ready or a `deadline`
`Instant` elapses), `connect_info`, `status`, and `destroy` — so the orchestrator
can compose higher-level readiness (e.g. tunnel-registration readiness) on top of
boot readiness, and so teardown is a distinct, idempotent step. `destroy` is
**required** to be idempotent.

`BackendRegistry` resolves backends by name and **fails closed**: an unknown name
yields `Error::BadParameter` rather than a default. It wraps a `HashMap<String,
Arc<dyn VmBackend>>`, keys each entry on the backend's own `name()`, and `names()`
returns a sorted vector for deterministic output. It derives `Clone` (cheap — the
values are `Arc`) so the orchestrator can hand copies to workers.

### `mock` — a real, connectable, deterministic backend

`MockBackend` is a full `VmBackend` with no external processes, kernel images, or
privileges, so the orchestrator's happy *and* error paths are testable in CI
without a hypervisor. Its `Inner` (behind a `std::sync::Mutex`) holds, per handle:

- a `watch::Sender<ComputeStatus>` — the runtime's observable status, and
- a `DuplexStream` — the **client** side of a genuinely connectable in-memory
  endpoint.

`provision` mints a monotonic handle id (`mock-<n>` from an `AtomicU64`), creates a
`watch` channel seeded at `Provisioning`, and opens a `tokio::io::duplex(64 KiB)`
pipe. It spawns a task that splits the **guest** side and `copy`s reads back to
writes — an echo server — and stores the **client** side for `take_endpoint` to
hand out to a test. It then advances to `Ready` with a deliberate determinism
choice: when `ready_delay.is_zero()` it sends `Ready` **synchronously** before
returning (so readiness does not depend on a background task being scheduled);
otherwise it spawns a task that sleeps the delay first — which is how a test forces
a `wait_ready` timeout.

`wait_ready` subscribes to the handle's `watch` receiver and loops: return `Ok` if
already `Ready`, else `Error::unavailable` if the `deadline` has passed, else
`tokio::time::timeout(deadline - now, rx.changed())` — a closed channel (runtime
gone) or an elapsed deadline both map to `Error::unavailable`. `status` returns the
current watched value, and notably a handle the backend **no longer knows about
reads as `Failed`** (not an error) — that drives the orchestrator's reconcile path.
`destroy` sends `Terminated` on the watch channel if the handle exists and is a
**no-op success for an unknown handle** (idempotency); with `fail_destroy` it
returns an error first. The internal `lock()` helper maps a poisoned mutex to
`Error::internal` rather than unwrapping, satisfying the no-panic lints.

### `conformance` — one suite every adapter must pass

`run_conformance(&dyn VmBackend)` mirrors the role of
`pw_backend::backendtest::run_conformance`: a single suite that *every* backend —
mock, Firecracker, Cloud Hypervisor, QEMU, Kata — must pass. The mock runs it in
CI; real backends run it behind env gates. It builds its spec **from the backend's
own capabilities** (`conformance_spec`): the first declared image kind and network
mode, with modest resources, so the spec is valid for any adapter. It runs three
checks:

- `lifecycle_roundtrip` — provision → start → wait_ready (30 s deadline) →
  `status` must equal `Ready` → `connect_info` must return a non-empty tunnel key →
  destroy.
- `destroy_is_idempotent` — provision then destroy twice; both must succeed.
- `capabilities_are_self_consistent` (sync) — the backend must declare at least one
  image kind and one network mode, otherwise no spec could be built.

Any deviation returns `Error::internal(..)`.

### `delegate` — the identity seam without the CA dependency

A Pathway must hold a **short-lived, non-renewable** identity derived from its
owner's authority — never a renewable bot credential or a user private key. The
`Delegator` trait is defined *here*, in the dependency-light core, so the
orchestrator and backends share one definition; the **default implementation**
(which talks to the auth API) lives in the orchestrator service, keeping the heavy
CA dependency out of this crate. `DelegatedCreds` mirrors `pw_ca::CertPair`
(cert/key/ca PEM) for the same reason. `delegate` takes the owner's
`CertIdentity`, a role set the caller has **already** constrained to a subset of
the owner's roles, the `pathway_id` to bind to, and a max `ttl`; implementations
issue a non-renewable, bot-name-less credential. The minted PEMs plus tunnel
coordinates become the `InjectedIdentity` written into `PathwaySpec.identity`.

## Data / Control Flow

The orchestrator (in the service crate) drives a backend through this crate's
contracts; the typical successful path:

```
validate_against(caps)        spec rejected here if unsupported (no side effect)
        |
        v
placements(spec) -> atomic Pending + reservation + operation/generation journal
        |
        v
delegate(owner, roles, ...) -> DelegatedCreds  --> InjectedIdentity --> spec.identity (overwritten)
        |
        v
provision_released(spec, placement, release) -> VmHandle   Pending -> Provisioning
        |
        v
start(handle)
        |
        v
wait_ready(handle, deadline)  Provisioning -> Ready   (mock: synchronous if ready_delay == 0)
        |
        v
connect_info(handle) -> ConnectInfo { tunnel_key: "pathway/<id>" }
        |
   ... runtime live, reachable only through the reverse tunnel ...
        |
        v
destroy(handle)               Ready -> Terminating -> Terminated   (idempotent)
```

Every status mutation the orchestrator records is gated by `can_transition`; a
backend whose handle has vanished reports `Failed` from `status`, feeding the
reconcile path.

## Key Design Decisions & Rationale

- **Dependency-light core to break cycles.** Backends and the orchestrator both
  depend on this crate; keeping it to errors/identity/serde/async-trait/tokio (no
  CA, no networking, no storage) lets them do so without a dependency cycle — the
  same pattern `pw-backend` uses for storage.
- **`VmBackend` as the single generalization seam.** One async trait means local,
  Firecracker, and remote backends are indistinguishable to the orchestration core;
  the granular verbs (`provision`/`start`/`wait_ready`/`connect_info`/`status`/
  `destroy`) let the core compose higher-level readiness and a distinct, idempotent
  teardown.
- **One validation gate, fail-closed.** `validate_against` is the *only* place a
  spec is checked against a backend, and it runs **before** any side effect; the
  registry likewise rejects unknown backends with `BadParameter` rather than a
  default.
- **`0` means uncapped; `>` is the boundary.** Encoding "no ceiling" as `0` keeps
  `Capabilities` flat, and comparing with `>` (not `>=`) makes a request equal to
  the ceiling valid — both pinned by tests so a flipped comparison fails.
- **Pure state machine in one function.** `can_transition` is a single `match` over
  the edge set, making the lifecycle exhaustively unit-testable; the orchestrator
  never mutates a record on an invalid transition.
- **`identity` serializes but is orchestrator-overwritten.** The field is
  `#[serde(default)]`, not `#[serde(skip)]`, because it must cross the wire to a
  remote host agent in `HostCommand::Provision`. The API guard is behavioral, not
  serde: `Orchestrator::create` unconditionally overwrites it with a freshly minted
  identity, so an API-supplied value has no effect.
- **A mock that is *real* where it matters.** It advances through the genuine
  status states and exposes a connectable echo endpoint, while
  synchronous-ready-when-delay-zero removes scheduling nondeterminism and the
  `MockControls` faults make the orchestrator's error paths testable without a
  hypervisor. A vanished handle reading as `Failed` (not an error) exercises
  reconcile.
- **`destroy` is idempotent by contract.** The trait documents it and the mock and
  conformance suite enforce it (repeat destroy + unknown-handle destroy both
  succeed), because teardown and reconcile may legitimately call it more than once.
- **Shared conformance suite, capability-derived spec.** A single `run_conformance`
  every adapter must pass — built from the backend's own capabilities so it is
  valid for any adapter — keeps real backends honest against the same contract the
  mock satisfies in CI.
- **`Delegator`/`DelegatedCreds` defined here, implemented elsewhere.** The seam
  lives in the core for a shared definition; the auth-API-backed implementation and
  the `pw_ca` dependency stay in the orchestrator service.

## Dependencies

- **Internal pw-\*:** `pw-errs` (`Error`/`Result` for every fallible path),
  `pw-identity` (`CertIdentity`, the owner identity passed to `Delegator`).
- **External:** `serde` / `serde_json` (the spec, capabilities, status, and handle
  types are serializable so they cross the wire to remote agents and persist);
  `async-trait` (`VmBackend`, `Delegator`); `tokio`
  (`io::{duplex, split, copy, DuplexStream}`, `sync::watch`, `time::{sleep,
  timeout}`, `spawn` in the mock). The dev-dependency is `tokio` (the async test
  harness) — no other test-only crates.

The CA dependency (`pw_ca`) and the auth-API client are deliberately **absent**;
they live in the orchestrator service that implements `Delegator`.

## Testing

Tests live in each module under `#[cfg(test)]` (with
`#![allow(clippy::unwrap_used, clippy::expect_used)]` scoped to the test modules).

- **`spec`** — `validate_against` coverage: a valid spec passes; unsupported image
  kind and network mode are rejected; the vcpus ceiling boundary (equal is OK, one
  over is rejected); mem and disk over-ceiling rejected; `0` ceilings mean uncapped
  (9999 vcpus etc. pass); restricted egress rejected when unsupported but allowed
  when supported.
- **`status`** — the edge set is asserted **exhaustively**: a `VALID` table of the
  nine edges, an all-pairs test asserting every pair not in the table is rejected
  (so adding or removing any single edge fails a test), self-transitions rejected,
  `Terminated` terminal with no successors, and the `is_live` classification.
- **`backend`** — registry resolution: a registered backend is found and returns
  its name; an unknown name yields `BadParameter` and `contains` is false; `names`
  is sorted.
- **`mock`** — provision reaches `Ready` and the in-memory endpoint echoes
  (`ping`); `fail_provision` injects an error; a 30 s `ready_delay` forces a
  `wait_ready` timeout against a 50 ms deadline; `destroy` is idempotent (repeat
  and unknown-handle both succeed) and can fail under `fail_destroy`; and the mock
  **passes `run_conformance`** (`mock_passes_conformance_suite`).

No `#[ignore]`d tests in this crate. Real backend adapters are expected to invoke
`run_conformance` themselves behind env gates.

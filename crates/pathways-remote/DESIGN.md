# pw-pathways-remote — Design

## Purpose and boundary

`RemoteBackend` implements `pw_pathways::VmBackend` over the reverse SSH tunnel to
`HostAgentServer`. The host dials outward; the control plane opens RPC channels toward the
host. No inbound host port is required. `HostRpcHandler` drives the local backend.

The orchestrator owns durable admission, reservations, operation identity, generation, and
cleanup. The transport chooses eligible placements and dispatches released runtime hooks;
it does not reserve or release quota independently.

## Registration and placement

`HostRegistry::new(Arc<dyn pw_backend::Backend>)` binds registration and utilization reads
to the same durable backend as Pathways admission. Each registration stores capabilities,
labels, capacity, and an exact backend revision alongside its process-local live SSH handle.
Removal is conditional on that registration revision, so a disconnected old registration
cannot remove its replacement.

Registration additionally checks the signed `HostBinding`, its current durable revision and
live host lease. Backend/host ID, labels, capability-profile digest, generation and lease ID
come from that binding, not an RPC claim. Lease expiry never exceeds source-certificate
expiry. A replaced or expired authority cannot retain placement merely because SSH is open.

`placements(required_labels)` returns eligible `Placement` values containing host ID,
capacity, and registration revision predicates. Labels require a matching superset.
Capacity zero means unbounded; eligibility reads durable `ReservationUsage`, not an atomic
process-local counter. The orchestrator checks the selected registration and capacity again
inside the atomic Pending/reservation/journal commit. Merely listing placements has no
reservation effect. No eligible connected host is an error.

`handle_checked(host_id, checks)` verifies the current registration predicates while selecting
its exact live handle. Provision dispatch uses the admitted placement checks. Subsequent
lifecycle calls select the current checked registration for the routed host. The channel
opener receives that already-selected handle; it never independently resolves a replacement.

`list() -> Result<Vec<HostInfo>>` returns secret-free, host-ID-sorted capabilities, labels,
capacity and durable utilization. Missing counters represent zero usage; backend, decoding,
and overflow errors propagate instead of fabricating free capacity. No tunnel handle is
exposed. Admin overview, host listing and metrics retain this fallible contract.

## RPC and release binding

Version-2 frames are a four-byte big-endian length followed by JSON. Both directions enforce
1 MiB; readers reject invalid length before allocation and writers reject oversize JSON
before publishing a header. Requests bind host ID/generation/lease, sequence, operation ID,
runtime owner/pathway/generation, phase deadline and a finite frame deadline. Commands cover
capabilities, provision, start, readiness, connection information, status, destroy, outcome
queries and cancellation. Positive runtime hooks require the audit `ReleaseRef`.

Provision carries a boxed specification (including one injected-identity field), admitted
placement and release reference. The host verifies `RuntimeScope::Provision(spec, placement)`
and rejects another target host. The
scope binds the exact arguments, injected operation/pathway/generation identity, and release.
Client-provided identities are discarded by the orchestrator; durable operation specifications
contain no injected credentials.

Start, readiness, connection information and status bind their exact handles to their release.
Readiness transfers a bounded duration rather than a process-local monotonic instant.
Replies correlate operation, sequence and action and distinguish accepted, completed,
already-completed, unknown-after-disconnect, stale-generation and typed rejection outcomes.
Destroy is a safety operation, not a positive credential/runtime release, and remains usable
during an audit publication outage under the orchestrator's retained cleanup ownership.

Guest registration probes use a separate authenticated source-authority channel. After checking
the complete host/runtime/owner/policy binding, the source sends exactly one result byte:
`0` means not yet registered; `1` means the exact registration is present. The host bounds the
read to three seconds and joins the channel guard after reading. Other bytes, EOF, timeout,
and authority errors are failures, never an unsigned substitute for “not yet registered.”
This permits boot-time polling without treating an absent guest as a broken authority channel.

## Channel lifecycle and uncertain outcomes

Each exchange opens an independent SSH channel, bounded to 10 seconds, with at most 64
in-flight frames/commands. Provision has a 30-second phase deadline; readiness is bounded to
60 seconds and destruction to 15 seconds. One stalled readiness RPC cannot serialize another
runtime's cleanup. Phase deadlines also apply locally when the requesting channel disappears.

The private host journal takes an exclusive flock, pins the operator anchor and durably
records generation, accepted operations, sequence advances and outcomes. Operation input
digests are streamed rather than allocating another serialized specification. Durable
acceptance precedes backend effects; dropped replies do not own or cancel the worker.
Identical retries recover the recorded outcome rather than reprovisioning. Status and
connection-info observations use fresh operation IDs so prior results cannot freeze state.

Runtime handles encode host ID/generation/lease, runtime ownership, provision operation and
inner backend handle. Legacy `host_id::inner` handles and mismatched authority are rejected.
Every bound backend receives an operation fence; cancellation, lease/source expiry and the
durable generation fence deny later effects. Unbound production runtime operations deny.

Lease checks and renewal sample wall time while holding the same lease mutex.
Mutex acquisition order therefore defines observation order; concurrent callers
cannot manufacture a rollback by acquiring the lock in the opposite order from
their timestamps. Real rollback, lease/source expiry, and generation replacement
still fence the session. The concurrent regression failed before this change in
0.01 seconds, then passed with the full 18-test remote suite; the pinned host also
completed the actual 47-check dual-owner Firecracker isolation inventory.

A lost reply remains pending/unknown, not successful destruction or failed allocation.
Transport failure is an error, never manufactured `ComputeStatus::Failed`. Cancellation
also remains unknown when effects may have started. Restart with live or uncertain mutating
records is quarantined until inventory reconciliation; a new generation alone is not proof
of absence or permission to adopt. Journal capacity exhaustion retains ownership and denies
new work. Only confirmed absence can support the orchestrator's quota release.

## Verification and scope

The integration suite exercises real in-process SSH/RPC framing with a mock runtime:
released lifecycle and conformance, credential transfer, empty/ineligible placement denial,
provision failure, disconnected-host cleanup denial, stale registration/generation rejection,
partial-reply recovery without duplicate allocation, and cancellation alongside unrelated
cleanup. Journal tests exercise exclusive ownership, runtime-root mismatch, altered anchors,
durable generation and unresolved-operation restart quarantine. Codec tests cover the exact
frame-size boundary and rejection without partial headers or waiting for invalid bodies.

Auth tests separately prove enrolled claim preservation, lease/source bounds, generation
advance and stale/non-host renewal denial through verified TLS possession. Real executable
startup smoke evidence is documented in `bins/pathways-host/DESIGN.md`.

These are transport/admission proofs, not guest-isolation evidence. T27 inventory-based
cleanup and T29 real-host qualification remain required. Public ingress stays closed.

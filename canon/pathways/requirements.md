---
schema_version: 1
id: OKF-F2ZZCR9QD17V
type: requirement
---

# Requirements Document — Pathways

## Problem

**Pathways** brings BEAMS-style ephemeral, isolated, identity-bound compute to pathwarden, but
generalized across *many* microVM and sandbox backends instead of Firecracker alone. A Pathway is a
short-lived, single-owner, network-isolated runtime (a microVM or equivalent sandbox) that carries a
delegated pathwarden identity (a short-lived certificate) and holds no static secrets; is reachable
only through the existing reverse tunnel + single-port proxy (no inbound ports on the runtime); has
policy-controlled egress routed through pathwarden's app tunnels with credentials injected proxy-side;
and is fully audited and automatically torn down when its owner's session expires, on explicit delete,
or on a lock.

The central engineering problem is the lack of a generalized backend abstraction: one
orchestration/lifecycle core that is backend-agnostic, plus thin, per-system adapters that encapsulate
the specifics of each microVM tool (Firecracker, Cloud Hypervisor, QEMU, Kata Containers, Cassowary,
and the broader awesome-microvm set), so that shared integration logic is written once and only the
genuinely backend-specific seams (provision, boot, reach, destroy) are re-implemented per adapter.
Crucially, a backend need not run on the control-plane host — a remote host backend must forward the
same trait operations to a separately-deployable Pathways host agent that runs VMs on its own box (a
local test machine, a customer's own VM fleet, or an AWS EC2 bare-metal instance running Firecracker),
dialing out to the control plane the same way relays do, so the same orchestration core drives local
and remote backends identically. This research is based on the BEAMS source (control-plane contract,
`tbot` VNet sidecar, RBAC, delegation sessions) and product description; Teleport's VMM/orchestrator
layer is closed-source, and Pathways implements that missing layer on top of pathwarden's existing
certificate, RBAC, lock, audit, reverse-tunnel, and proxy components.

## Requirements

### Requirement 1 — Pathway resource and lifecycle API

#### User Story: As a developer or agent operator, I want to create, inspect, and delete ephemeral Pathways through pathwarden's control plane, so that I can run isolated workloads on demand.

#### Acceptance Criteria

[REQ-001] WHEN an authorized client calls `CreatePathway` with a valid spec THEN the system SHALL persist a Pathway record, provision the runtime via the selected backend, and return only after the runtime is reachable (or a deadline elapses).
[REQ-002] WHEN `CreatePathway` is called THEN the system SHALL assign a unique Pathway id and record the requesting identity as the Pathway `owner`.
[REQ-003] WHEN an authorized client calls `GetPathway`/`ListPathways` THEN the system SHALL return the Pathway record(s) including current `compute_status`, `owner`, backend name, and reachability metadata.
[REQ-004] WHEN an authorized client calls `DeletePathway` THEN the system SHALL tear down the runtime via the backend and remove the record only after teardown is acknowledged (or forced after a deadline).
[REQ-005] IF `CreatePathway` provisioning fails or times out THEN the system SHALL mark the Pathway failed, attempt best-effort teardown of any partial runtime, and return a fail-closed error (never a success).
[REQ-006] IF a client requests a Pathway it does not own (and is not an admin) THEN the system SHALL deny the request with an authorization error and SHALL NOT disclose the Pathway's existence beyond a generic denial.

### Requirement 2 — Generalized backend abstraction (`VmBackend`)

#### User Story: As a pathwarden maintainer, I want a single backend trait that all microVM systems implement, so that adding a new VM system reuses the shared orchestration logic and only adds the system-specific seams.

#### Acceptance Criteria

[REQ-007] The system SHALL define a backend abstraction with at minimum these operations: `provision(spec)`, `start(handle)`, `wait_ready(handle, deadline)`, `connect_info(handle)`, `status(handle)`, and `destroy(handle)`, each returning `Result` (no panics, no `unwrap`/`expect`).
[REQ-008] The system SHALL define a backend-agnostic `PathwaySpec` (image/source, vCPU, memory, disk, network mode, identity binding, egress policy, labels/metadata) that is the *only* input the orchestration core passes to a backend.
[REQ-009] Each backend SHALL expose a `Capabilities` descriptor declaring which spec features it supports (e.g. supported image kinds, network modes, snapshot/vsock support, resource bounds).
[REQ-010] WHEN a `PathwaySpec` requests a feature a backend's `Capabilities` does not declare THEN the system SHALL reject the create with a validation error before any provisioning side effect occurs.
[REQ-011] The orchestration core (lifecycle state machine, persistence, identity binding, RBAC, audit, teardown) SHALL contain no backend-specific code paths; backend-specific logic SHALL live only behind the trait, and local vs. remote backends SHALL be indistinguishable to the core.
[REQ-012] The system SHALL resolve a backend by name from a registry, and IF the named backend is not registered THEN it SHALL reject the create with a clear error.

### Requirement 3 — Deterministic mock backend for testing

#### User Story: As a pathwarden developer, I want a fully in-process mock backend, so that the entire Pathways lifecycle and RBAC can be unit/integration tested in CI without a hypervisor.

#### Acceptance Criteria

[REQ-013] The system SHALL provide a mock backend that implements `VmBackend` entirely in-process with no external processes, kernel images, or privileges.
[REQ-014] WHEN the mock backend provisions a Pathway THEN it SHALL transition through the same compute-status states as a real backend and expose a connectable in-memory endpoint.
[REQ-015] The mock backend SHALL support deterministic fault injection (provision failure, readiness timeout, destroy failure) so error paths from Requirements 1, 6, and 12 are testable.
[REQ-016] WHEN the shared backend conformance suite runs against the mock backend THEN all conformance assertions SHALL pass.

### Requirement 4 — Firecracker reference backend (local)

#### User Story: As an operator, I want a working Firecracker backend running on the local host, so that Pathways delivers real microVM isolation as the reference implementation.

#### Acceptance Criteria

[REQ-017] The Firecracker backend SHALL implement `VmBackend` by driving the Firecracker REST API over its per-VM Unix domain socket (boot source, drives, machine config, network interface, instance start/stop).
[REQ-018] WHEN provisioning THEN the backend SHALL configure a guest with the supplied kernel, rootfs, vCPU/memory limits, and a network interface bound to the host networking seam (Requirement 8).
[REQ-019] WHEN `wait_ready` is called THEN the backend SHALL report ready only after the guest's in-VM access agent has registered its reverse tunnel (Requirement 7), not merely after boot.
[REQ-020] IF the Firecracker process or socket becomes unavailable THEN `status` SHALL report the runtime as failed and `destroy` SHALL reclaim host resources (socket, tap device, process) idempotently.
[REQ-021] The Firecracker backend SHALL declare `Capabilities` accurately (e.g. kernel+rootfs image kind, supported network modes) so Requirement 2.4 validation holds.

### Requirement 5 — Remote host backend and deployable Pathways host agent

#### User Story: As an operator or customer, I want to run Pathway VMs on separate hosts — a local test box, my own VM fleet, or an AWS EC2 bare-metal instance running Firecracker — via a deployable host agent, so that the control plane needn't run VMs itself and compute can be located and scaled independently.

#### Acceptance Criteria

[REQ-022] The system SHALL provide a **remote backend** (control-plane side) that implements `VmBackend` by forwarding lifecycle operations (`provision`/`start`/`wait_ready`/`connect_info`/`status`/ `destroy`) to a separately-deployed **Pathways host agent**, carrying the same `PathwaySpec`, `Capabilities`, and status types as the local trait so the core treats it identically (Requirement 2.5).
[REQ-023] The system SHALL provide a deployable **Pathways host agent** binary that runs on a VM host, executes a local `VmBackend` (e.g. Firecracker or mock) to manage real VMs, and serves the lifecycle operations requested by the control plane.
[REQ-024] The host agent SHALL connect to the control plane using pathwarden's existing **outbound reverse-tunnel + mTLS** model (it dials out; it exposes no inbound port), authenticating via a join token/certificate exactly like relays/connectors and registering itself as an available Pathways host keyed by its certificate identity.
[REQ-025] The host agent SHALL be authorized as a Pathways host before it can receive provisioning commands; IF an unauthorized or unregistered agent attempts to register or accept commands THEN the system SHALL deny it.
[REQ-026] WHEN one or more host agents are registered THEN the remote backend SHALL select an eligible host for a new Pathway by capability/capacity/labels, and IF no eligible host is available THEN it SHALL fail closed with an unavailable error.
[REQ-027] The remote backend and host agent SHALL be testable locally: running both on a single machine (the agent driving the mock or a local Firecracker) SHALL exercise the full remote protocol end to end.
[REQ-028] The host agent SHALL be deployable on AWS (e.g. an EC2 bare-metal instance) running Firecracker, such that "AWS-hosted Firecracker" is reached through the same remote protocol with no control-plane code changes.
[REQ-029] IF the channel to a host agent drops mid-lifecycle THEN the control plane SHALL mark affected Pathways `Failed` and reconcile on reconnect, and the host agent SHALL reclaim orphaned VMs, consistent with the teardown/reconcile rules (Requirement 12).

### Requirement 6 — Compute-status state machine and create-until-ready

#### User Story: As a client, I want `CreatePathway` to return only when the Pathway is actually usable, and to expose a clear status, so that I never receive an address I cannot connect to.

#### Acceptance Criteria

[REQ-030] The system SHALL model Pathway compute status as an explicit state machine with at least: `Pending → Provisioning → Ready → Terminating → Terminated`, plus a terminal `Failed`.
[REQ-031] WHEN provisioning is in progress THEN `GetPathway` SHALL report `Provisioning`; WHEN the runtime is reachable THEN it SHALL report `Ready`.
[REQ-032] WHEN `CreatePathway` is invoked THEN the call SHALL block until status reaches `Ready` or a configurable readiness deadline elapses.
[REQ-033] IF the readiness deadline elapses before `Ready` THEN the system SHALL mark the Pathway `Failed`, trigger teardown, and return a deadline error.
[REQ-034] The state machine SHALL only permit valid transitions; an invalid transition request SHALL be rejected without mutating state.

### Requirement 7 — Access through the existing tunnel and single-port proxy

#### User Story: As a user, I want to reach my Pathway over the same single-port proxy I already use, with no inbound ports opened on the runtime, so that isolation and the existing trust model hold.

#### Acceptance Criteria

[REQ-035] The runtime SHALL be reachable only via an **outbound** reverse tunnel registered with the proxy (the in-VM access agent dials out, mirroring relays/connectors); the runtime SHALL expose no inbound listener to the network.
[REQ-036] WHEN a user with access connects via the single-port proxy (ALPN-routed) to a Pathway target THEN the proxy SHALL bridge the connection into the Pathway's tunnel channel, re-verifying the presented certificate on the runtime side (defense in depth), consistent with the existing relay path.
[REQ-037] WHEN a Pathway registers its tunnel THEN the proxy SHALL key it by the Pathway identity/owner so a user can only be bridged to Pathways they are authorized for.
[REQ-038] IF no live tunnel exists for a requested Pathway THEN the proxy SHALL fail closed with an unavailable error.
[REQ-039] The system SHALL support at least interactive SSH access to a Pathway; HTTP/TCP app-style access to a Pathway SHALL reuse the existing app-bridge path.

### Requirement 8 — Host networking seam

#### User Story: As a maintainer, I want host-side networking abstracted behind the backend, so that each VM system configures connectivity its own way while the core stays networking-agnostic.

#### Acceptance Criteria

[REQ-040] The system SHALL define a networking seam (e.g. tap device / bridge / vsock / user-mode) that a backend implements according to its VM system's requirements.
[REQ-041] WHEN a backend provisions networking THEN it SHALL grant the guest only what is needed to (a) establish the outbound control tunnel to the proxy and (b) perform policy-controlled egress (Requirement 10); it SHALL NOT expose the guest to arbitrary inbound traffic.
[REQ-042] WHEN a Pathway is destroyed THEN its networking resources (tap/bridge/veth/etc.) SHALL be released idempotently, with no leaked host devices after teardown.
[REQ-043] IF networking setup fails during provisioning THEN provisioning SHALL fail closed and trigger teardown of any partially created host resources.

### Requirement 9 — Delegated identity with no static secrets

#### User Story: As a security owner, I want each Pathway to act with a short-lived delegated identity and hold no long-lived secrets, so that a compromised Pathway cannot exfiltrate durable credentials or escalate privilege.

#### Acceptance Criteria

[REQ-044] WHEN a Pathway is provisioned THEN the system SHALL bind it to a **delegated, short-lived** certificate derived from the requesting owner's authority, reusing pathwarden's bot→impersonate→app delegation model; the runtime SHALL receive no renewable bot credential and no user private key.
[REQ-045] The delegated identity SHALL be **non-renewable beyond the Pathway's lifetime** and SHALL be scoped to the roles the owner is permitted to delegate (a subset, never a superset).
[REQ-046] WHEN a Pathway's in-VM agent needs credentials to reach an internal app THEN it SHALL obtain per-app short-lived credentials at point of use (mirroring the connector impersonate→app chain), not from stored secrets.
[REQ-047] WHEN a Pathway terminates THEN its delegated identity SHALL no longer be usable (bounded lifetime and/or revocation), and any issued per-app credentials SHALL be short-lived.
[REQ-048] IF a request attempts to provision a Pathway with roles exceeding the owner's delegatable set THEN the system SHALL reject it with an authorization error.

### Requirement 10 — Policy-controlled egress

#### User Story: As a security owner, I want to constrain what a Pathway can reach on the network, so that agent workloads cannot make uncontrolled outbound connections.

#### Acceptance Criteria

[REQ-049] The system SHALL support at least two egress modes: `Restricted` (only explicitly allowed destinations) and `Unrestricted` (open egress), selectable per Pathway in its spec.
[REQ-050] WHEN egress mode is `Restricted` THEN the Pathway SHALL only be able to reach destinations on its allow-list, and all other outbound connection attempts SHALL be denied.
[REQ-051] The system SHALL enforce egress by **transparently intercepting** all of the guest's outbound network traffic via a userspace TUN device — without the guest application configuring a proxy, resolver, or any awareness of the interception. WHEN the guest initiates a connection THEN the interceptor SHALL resolve the destination (including FQDN→service resolution), apply the egress policy, and forward only permitted flows.
[REQ-052] WHEN a Pathway reaches an internal app destination THEN the connection SHALL be routed through a pathwarden app tunnel with credentials injected proxy-side, never from secrets resident in the guest.
[REQ-053] WHEN a guest DNS query is issued THEN the interceptor SHALL answer it (resolving internal pathwarden app names to interceptor-local addresses it can capture), so name resolution itself is policy-mediated and requires no guest `/etc/resolv.conf` change beyond what the runtime injects.
[REQ-054] The egress allow-list and mode SHALL be set at creation; an update that loosens egress beyond what the owner's RBAC permits SHALL be rejected.
[REQ-055] IF a backend cannot provide the networking primitive the transparent interceptor requires (e.g. a TUN/tap or vsock path) THEN that backend SHALL declare it lacks the capability (Requirement 2.3) and the system SHALL reject `Restricted`-mode creates on it.

### Requirement 11 — Ownership, RBAC, and quotas

#### User Story: As an administrator, I want to govern who can create Pathways, on which backends, with what resources, and how many, so that Pathways usage stays within policy and capacity.

#### Acceptance Criteria

[REQ-056] The system SHALL treat `Pathway` as an RBAC-governed resource kind with owner-scoped label matchers, so a non-admin can see and act on only the Pathways they own.
[REQ-057] WHEN a client without a role permitting Pathway creation calls `CreatePathway` THEN the system SHALL deny it (deny-by-default).
[REQ-058] The system SHALL enforce per-spec authorization: a role MAY restrict allowed backends, maximum vCPU/memory/disk, allowed image sources, and allowed egress modes; a create exceeding any limit SHALL be rejected.
[REQ-059] WHEN a per-owner or cluster Pathway quota is reached THEN further `CreatePathway` calls SHALL be rejected with a quota error until capacity frees.
[REQ-060] An administrator SHALL be able to list and delete any Pathway regardless of owner.

### Requirement 12 — Expiry, teardown, and lock-driven revocation

#### User Story: As an operator, I want Pathways to be reliably reclaimed — on expiry, on owner-session end, and on a lock — so that ephemeral runtimes never outlive their purpose.

#### Acceptance Criteria

[REQ-061] Each Pathway SHALL carry an `expires` time independent of its record-deletion time, so the orchestrator controls reclamation and the record persists until teardown completes.
[REQ-062] WHEN a Pathway's `expires` time passes THEN a reaper SHALL tear down the runtime and then remove the record.
[REQ-063] WHEN a lock is created for a Pathway's owner THEN any live Pathways owned by that user SHALL be torn down promptly (reusing the existing lock-watch/cancel mechanism).
[REQ-064] WHEN the owner's originating session ends THEN the owner's Pathways SHALL be eligible for teardown.
[REQ-065] IF teardown of a runtime fails THEN the system SHALL retry with backoff and surface the runtime as `Failed`, and SHALL NOT delete the record until host resources are confirmed reclaimed or an operator forces deletion.
[REQ-066] WHEN the control plane (or a host agent) restarts THEN it SHALL reconcile persisted Pathway records against live backend runtimes, tearing down orphans and marking unrecoverable ones `Failed`.

### Requirement 13 — Audit of lifecycle and access

#### User Story: As a compliance owner, I want every Pathway lifecycle and access event recorded, so that there is complete, immutable visibility into ephemeral compute.

#### Acceptance Criteria

[REQ-067] WHEN a Pathway is created, becomes ready, is accessed, or is torn down THEN the system SHALL emit a distinct audit event including Pathway id, owner, backend, host agent (if remote), and outcome.
[REQ-068] WHEN a create/access is denied by RBAC, quota, lock, or capability validation THEN the system SHALL emit an audit event recording the denial and its reason.
[REQ-069] Audit events for Pathways SHALL flow through the existing `pw-audit` log and be searchable by kind and by owner.
[REQ-070] IF the audit buffer overflows THEN the existing overflow marker SHALL be observable (no silent loss).

### Requirement 14 — Additional backends behind the same trait (Should)

#### User Story: As a maintainer, I want Cloud Hypervisor, QEMU, and Kata Containers supported through the same trait, so that operators choose a VM system without changing the core.

#### Acceptance Criteria

[REQ-071] The system SHALL provide additional backend adapters (Cloud Hypervisor via its REST socket, QEMU via QMP/command-line, Kata via its container/shim runtime) implementing the same `VmBackend` trait, usable either locally or behind the remote host agent (Requirement 5).
[REQ-072] Each additional backend SHALL pass the shared backend conformance suite (the same one the mock and Firecracker backends pass).
[REQ-073] WHEN an additional backend is selected by name THEN the orchestration core SHALL drive it through the identical lifecycle with no backend-specific branches in the core.
[REQ-074] Each additional backend SHALL declare accurate `Capabilities`, and capability-gated validation (Requirement 2.4) SHALL hold for it.
[REQ-075] Adding a new backend SHALL require implementing only the trait + capabilities + a conformance registration — no changes to the Pathway API, persistence, RBAC, or audit code.

### Requirement 15 — Session recording for Pathway access (Should)

#### User Story: As a compliance owner, I want interactive Pathway sessions recordable, so that agent activity can be replayed.

#### Acceptance Criteria

[REQ-076] WHEN session recording is enabled for a Pathway THEN interactive access sessions SHALL be recorded through the existing `pw-session` `Recorder` abstraction.
[REQ-077] WHEN recording is disabled THEN access SHALL proceed without recording and without error.
[REQ-078] Recording SHALL not block or fail the session if the recorder sink is the no-op recorder.

[REQ-079] ---

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Designs

- OKF-Y9X8NDQN0XK3

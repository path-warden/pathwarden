---
type: "Concept"
title: "Implementation Plan — Pathways"
description: "Sequenced to prove the backendagnostic core against the Mock backend and the full orchestrator lifecycle before any privileged hypervisor work, so progress is never blocked on a VM"
resource: "pathways/tasks.md"
tags:
  - "pathways"
  - "tasks"
  - "implementation"
  - "plan"
timestamp: "2026-06-30T22:30:32Z"
---
# Implementation Plan — Pathways

> [!summary]
> - [x] 8.2 Define Orchestrator struct (backends, store, rbac, locks, audit, registry, delegator, pool, hosts, policy, cluster, readinesstimeout) and PathwayPolicy resolution (most-permissive union of...

Sequenced to prove the backend-agnostic core against the Mock backend and the full orchestrator
lifecycle **before** any privileged hypervisor work, so progress is never blocked on a VM host. Every
crate keeps the project rules: `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used,
clippy::expect_used, clippy::panic)]`, `Result`-only error handling, and `cargo clippy` after each
file change. Tests are written before/with implementation (TDD).

References point at `specs/pathways/requirements.md`.

---

- [x] 1. Scaffold the `pw-pathways` core crate and its data models
  - New crate `crates/pathways` (`pw-pathways`); add to root `Cargo.toml` workspace members; deps kept
    light (`pw-errs`, `pw-identity`, `serde`, `async-trait`, `tokio`).
  - References: Requirement 2.2, 2.3
  - [x] 1.1 Create the crate, lib lints/forbid headers, and wire it into `[workspace] members`.
  - [x] 1.2 Define `PathwaySpec`, `ImageSource`, `NetworkMode`, `EgressPolicy`/`EgressMode`,
        `InjectedIdentity`, `Capabilities`, `ImageKind`, `ConnectInfo`, `VmHandle` (serializable) with
        serde derives. (Req 2.2, 2.3, 10.1)
  - [x] 1.3 Implement `spec.validate_against(&Capabilities) -> Result<()>` and write the
        accept/reject unit-test matrix (unsupported image kind, network mode, over-ceiling
        vcpu/mem/disk, `Restricted` egress on a backend without the capability). (Req 2.4, 10.7)

- [x] 2. Implement the `ComputeStatus` state machine
  - References: Requirement 6.1, 6.5
  - [x] 2.1 Define `ComputeStatus` (`Pending/Provisioning/Ready/Terminating/Terminated/Failed`) and
        `fn can_transition(from, to) -> bool` matching the design's edge set.
  - [x] 2.2 Write the exhaustive transition unit test: every valid edge passes, every invalid edge is
        rejected (mutation-sensitive — no `>=`/`>` style ambiguity).

- [x] 3. Define the `VmBackend` trait, `BackendRegistry`, and the conformance suite
  - References: Requirement 2.1, 2.5, 2.6
  - [x] 3.1 Define `#[async_trait] trait VmBackend` (`name`, `capabilities`, `provision`, `start`,
        `wait_ready`, `connect_info`, `status`, `destroy`) — all `Result`.
  - [x] 3.2 Implement `BackendRegistry` (name → `Arc<dyn VmBackend>`); unknown-name returns an error.
        Unit-test resolve + unknown. (Req 2.6)
  - [x] 3.3 Write `pub async fn run_conformance(b: &dyn VmBackend) -> Result<()>` mirroring
        `pw_backend::backendtest`: provision→start→wait_ready→connect→status→destroy roundtrip,
        destroy idempotence, and the fault-injection error paths.

- [x] 4. Implement the Mock backend and pass conformance
  - References: Requirement 3.1, 3.2, 3.3, 3.4
  - [x] 4.1 Implement `mock::MockBackend` fully in-process: provision advances
        `Pending→Provisioning→Ready`; `connect_info` returns an in-memory duplex endpoint;
        `wait_ready` resolves on the ready signal.
  - [x] 4.2 Add `MockControls { fail_provision, ready_delay, fail_destroy }` for deterministic fault
        injection. (Req 3.3)
  - [x] 4.3 Add `#[tokio::test]` running `run_conformance(&MockBackend::new())` — green. (Req 3.4)

- [x] 5. Add Pathways foundations to existing shared crates
  - References: Requirement 11.1, 13.1, 13.3
  - [x] 5.1 `pw-rbac`: add `ResourceKind::Pathway`; unit-test that owner-label selectors
        (`{{internal.username}}`) match/deny correctly for the new kind. (Req 11.1)
  - [x] 5.2 `pw-audit`: add event-kind constants `pathway.created/ready/accessed/terminated/denied/
        failed`. (Req 13.1)
  - [x] 5.3 `pw-config`: add an optional `[pathways]` section (`PathwaysConfig`:
        `enabled`, `default_backend`, `readiness_timeout`, `max_total`, per-role limits map,
        host-select labels) with `deny_unknown_fields`; unit-test `PATHWARD_PATHWAYS_*` overrides.

- [x] 6. Make `pw-tunnel` channel handling generic (additive, non-breaking)
  - References: Requirement 7.1, 7.2, 7.5
  - [x] 6.1 Add `#[async_trait] trait ChannelHandler { async fn handle(&self, Box<dyn RwStream>) ->
        Result<()> }` and `serve_relay_with(stream, host_key, Arc<dyn ChannelHandler>)`.
  - [x] 6.2 Refactor the existing read-cert-header→verify→bridge logic into a provided
        `CertRoutedHandler`, and reimplement `serve_relay`/`RelayConfig` as a thin wrapper over
        `serve_relay_with`. Existing tunnel tests must stay green (parity).
  - [x] 6.3 Add `RelayPool::open_raw(relay_id) -> Result<Channel<Msg>>` (no cert header) for SSH and
        RPC channels; unit-test it alongside the existing `open`.

- [ ] 7. Implement delegated identity issuance (no static secrets)
  - References: Requirement 9.1, 9.2, 9.4, 9.5
  - [x] 7.1 `pw-pathways`: define `#[async_trait] trait Delegator { async fn delegate(owner, roles,
        pathway_id, ttl) -> Result<CertPair> }`.
  - [x] 7.2 `services/auth`: add `POST /auth/v1/issue/tls/delegated` (orchestrator-only) issuing a
        **non-renewable, bot-name-less** cert with `username = owner`, `roles = delegated_subset`, and
        `route_to_app = pathway/<id>`; guard the caller identity. Unit-test: roles never exceed the
        provided subset; renewable/bot_name are cleared; non-privileged caller rejected. (Req 9.2/9.5)
  - [x] 7.3 Implement the default `Delegator` (in `services/pathways`) that enforces
        `roles ⊆ owner.roles ∩ limits.delegatable` then calls the new route. Unit-test the subset
        enforcement and the reject-on-superset path.

- [x] 8. Implement the Orchestrator lifecycle core (Mock-backed)
  - References: Requirement 1, 6, 11
  - [x] 8.1 New service crate `services/pathways` (`pw-pathways-svc`); add to workspace; define
        `Pathway` record + the `/pathways/<id>` persistence helpers over `pw-backend`.
  - [x] 8.2 Define `Orchestrator` struct (backends, store, rbac, locks, audit, registry, delegator,
        pool, hosts, policy, cluster, readiness_timeout) and `PathwayPolicy` resolution
        (most-permissive union of per-role `PathwayLimits`). Unit-test limit resolution. (Req 11.3)
  - [x] 8.3 Implement `create`: authorize → policy/limits → quota → capability validation → delegate →
        persist `Pending` → (host select for remote, deferred to task 11) → `provision` → `start` →
        compose readiness (`wait_ready` + pool key `pathway/<id>`, bounded by `readiness_timeout`) →
        `Ready`. Emit audit at each gate. (Req 1.1–1.5, 6.2–6.4, 13.1/13.2)
  - [x] 8.4 Implement `get`/`list` (owner-scoped; admin sees all; non-owner → generic `AccessDenied`,
        no disclosure) and `delete` (`Terminating`→`destroy`→record delete; failure keeps record +
        `Failed`). (Req 1.3, 1.4, 1.6, 12.5)
  - [x] 8.5 Integration tests against `MockBackend`: full create→ready→delete; RBAC denial; quota
        rejection; capability rejection; provision-failure → `Failed` + best-effort teardown;
        readiness-timeout → `Failed`. (Req 1.5, 2.4, 6.4, 11.2, 11.4)

- [x] 9. Implement the background `PathwaysSvc` loops
  - References: Requirement 12.1, 12.2, 12.3, 12.6
  - [x] 9.1 Implement `impl Service for PathwaysSvc` (supervisor `Service` trait) holding an
        `Arc<Orchestrator>` and a `CancellationToken`.
  - [x] 9.2 Reaper loop: scan `/pathways/`, teardown+delete anything past `expires_at` or
        `Failed`-and-reclaimable. Integration-test expiry reclamation. (Req 12.1, 12.2)
  - [x] 9.3 Lock-watch loop: reuse the `services/app/session.rs::monitor_lock` pattern over owners of
        live Pathways; on a lock `Put`, teardown that owner's live Pathways (and immediate teardown if
        already locked at start). Integration-test both. (Req 12.3)
  - [x] 9.4 Reconcile: on startup + periodically, `status(handle)` each persisted Pathway; no live
        runtime → `Failed`/teardown. Integration-test orphan cleanup after a simulated restart. (Req
        12.6)

- [x] 10. Wire the Pathways auth API routes
  - References: Requirement 1.1–1.4, 1.6
  - [x] 10.1 Add `Arc<Orchestrator>` to `AuthState`; add routes `POST/GET /auth/v1/pathways`,
        `GET/DELETE /auth/v1/pathways/:id` with thin handlers using `extract_client_cert`.
  - [x] 10.2 Define `CreateReq`/response DTOs (serde, `deny_unknown_fields`); ensure `identity` is
        never client-settable. Handler unit/integration tests for each route incl. the non-owner
        generic-denial. (Req 1.6)

- [x] 11. Implement the remote backend + host-agent server and registry
  - References: Requirement 5.1, 5.5, 5.8, 2.5
  - [x] 11.1 New crate `crates/pathways-remote` (`pw-pathways-remote`); define `HostCommand`/
        `HostReply` enums (serde) and the length-prefixed framed read/write helpers.
  - [x] 11.2 Implement `HostAgentServer` = `serve_relay_with` + `HostRpcHandler { backend: Arc<dyn
        VmBackend> }` dispatching each framed command to the local backend and writing the reply.
  - [x] 11.3 Implement `RemoteBackend` (`impl VmBackend`) using a persistent request/reply channel per
        host, mapping `Err` → typed `Error`; its `VmHandle` encodes `host_id::inner`. (Req 5.1, 2.5)
  - [x] 11.4 Implement `HostRegistry` (`host_id → Arc<Handle>` + advertised caps/labels/capacity) and
        `select(labels)` (fail closed if none). Inventory presence is mirrored by the host-agent
        binary (Task 13). (Req 5.5)
  - [x] 11.5 Round-trip test over `tokio::io::duplex`: `HostAgentServer` + `RemoteBackend` driving
        `MockBackend` exercises every command; a dropped host → `Status` Failed (Req 5.6, 5.8).
  - [x] 11.6 Integrate host selection into `Orchestrator::create` for remote backends (host_id
        recorded from the composed handle). (Req 5.5)

- [x] 12. Extend the proxy dispatch for host agents and pathway tunnels
  - References: Requirement 7.2, 7.3, 7.4, 5.3, 5.4
  - [x] 12.1 `Route::Tunnel` handler: after `connect_proxy`, inspect the verified peer cert
        (`parse_cert_der`) — `pathways-host` role → `HostRegistry`; CN/route `pathway/<id>` →
        `pool.register("pathway/<id>", handle)`; else existing relay registration. (Req 5.3/5.4, 7.3)
  - [x] 12.2 `route_relay` (user access): derive the pool key from the user cert's `route_to_app.name`;
        for a Pathway+SSH use `open_raw`, for Pathway+app keep the cert-header `open`; no live tunnel →
        `Unavailable`. Preserve `pool.any()` fallback for plain apps. (Req 7.2, 7.4, 7.5)
  - [x] 12.3 Extend the proxy capstone integration test: user SSH → proxy (`proxy-ssh`) → pool key
        `pathway/<id>` → raw-echo handler (in-VM `serve_ssh` substitute) → asserted byte round-trip,
        with a second pathway registered to prove correct routing.

- [x] 13. Implement the deployable host-agent binary
  - References: Requirement 5.2, 5.3, 5.6, 5.7
  - [x] 13.1 New `bins/pathways-host` mirroring `bins/relay/src/main.rs`: fetch CA → join (role
        `pathways-host`) → open the outbound mTLS tunnel and run `HostAgentServer`, reconnect with
        backoff.
  - [x] 13.2 `--backend firecracker|mock` selects the local `VmBackend`; agent + RemoteBackend round
        trip is covered by the duplex test in Task 11.5. (Req 5.6)

- [x] 14. Implement the in-VM access agent binary (SSH access)
  - References: Requirement 7.1, 7.5, 15.1
  - [x] 14.1 New `bins/pathway-agent`: read injected config (delegated cert/key, CA, proxy addr/sni,
        SSH CA) from env/files.
  - [x] 14.2 Open the outbound mTLS tunnel keyed `pathway/<id>` via a `ChannelHandler` whose
        `handle(stream)` calls `pw_ssh::server::serve_ssh(stream, host_key, ca_pubkeys)`. Tested
        against an in-memory russh client (transport completes, auth-none rejected). Recorder wrap is
        completed in Task 18.5. (Req 7.1/7.5)

- [x] 15. Implement transparent egress interception (Must)
  - References: Requirement 10.1–10.7
  - New crate `crates/pathways-egress` (`pw-pathways-egress`); 15 tests, clippy clean.
  - [x] 15.1 `classify(dest, &EgressPolicy, internal_apps) -> EgressDecision` (InternalApp | Forward |
        Drop); unit-tested matrix incl. on-list, off-list, **near-miss subdomain**, suffix-not-subdomain,
        case/trailing-dot, internal-app precedence, `Unrestricted` vs `Restricted`. (Req 10.1/10.2/10.6)
  - [x] 15.2 `DnsResolver`: internal app names → stable interceptor-local CGNAT addresses; external
        names passed-through/denied per mode. Unit-tested. (Req 10.5)
  - [x] 15.3 `forward_internal_app`/`forward_external` over a `Dialer` seam (the app-tunnel/NAT dial,
        creds injected proxy-side); integration-tested with a stub echo upstream. (Req 10.4)
  - [x] 15.4 `PacketSource` seam + `EgressInterceptor.run`/`handle` (classify → forward/drop),
        cross-platform-tested via `MockPacketSource` (forward, fail-closed drop, drain). The Linux TUN
        device source is `cfg(target_os="linux")` in `mod tun`; full `smoltcp` packet→Flow reassembly
        and the agent spawn remain the `PATHWAYS_TUN_TEST=1` Linux-gated piece (design §7 risk). (Req 10.3)

- [x] 16. Implement the Firecracker backend (reference real backend)
  - References: Requirement 4.1–4.5, 8.1–8.4
  - [x] 16.1 New crate `crates/pathways-firecracker`; minimal HTTP/1.1-over-Unix-socket client
        (`mod http`: machine-config, boot-source, drives, network-interfaces, actions, mmds).
  - [x] 16.2 `provision` (tap-first fail-closed, spawn process+socket, configure guest, inject
        identity via MMDS), `start`, `wait_ready` (process+API liveness), `status`, idempotent
        `destroy` (process+tap+socket), accurate `capabilities`. (Req 4.1–4.5). Wired into
        `pathways-host --backend firecracker`.
  - [x] 16.3 Host networking seam (`mod net`: idempotent tap create/up/addr + teardown; fail-closed
        setup tears down partial state). (Req 8.1–8.4)
  - [x] 16.4 Env-gated conformance test (`PATHWAYS_FC_TEST=1`) running
        `run_conformance(&FirecrackerBackend)`; unit tests cover handle roundtrip + capability gating.

- [x] 17. Wire the orchestrator into the server and the CLIs
  - References: Requirement 1, 5, 11
  - [x] 17.1 `bins/pathward-server/main.rs`: `build_orchestrator` (env-gated by
        `PATHWARD_PATHWAYS_ENABLED`) builds the `BackendRegistry` (mock + firecracker + remote), a
        default owner-scoped `pathway-user` role + policy, shares `locks`/`audit`/`pool`/`hosts`,
        injects the `Orchestrator` into `AuthState`, registers `PathwaysSvc`, and passes the shared
        `HostRegistry`/`pool` to the proxy. `PATHWARD_PATHWAYS_REQUIRE_TUNNEL` toggles
        pool-vs-immediate readiness.
  - [x] 17.2 `bins/pathward`: `pathway create|list|get|delete` (auth API over `pathward-auth`); `ssh`
        prints the pathway-routed access guidance (user access-cert issuance is out of scope).
  - [x] 17.3 `bins/pathwardctl`: admin `pathway list|delete` (any owner, admin RBAC bypass). (Req 11.5)
  - [x] 17.4 `test/e2e.sh` extended (mock backend): create → Ready → list → get → admin list → delete.
        **E2E: ALL CHECKS PASSED.**

- [x] 18. Should-tier: additional backends and session recording
  - References: Requirement 13 (additional backends), 14, 15
  - [x] 18.1 `crates/pathways-cloud-hypervisor`: `VmBackend` via the CH REST socket (vm.create/boot/
        ping/shutdown); env-gated conformance (`PATHWAYS_CH_TEST`); declares snapshot capability.
  - [x] 18.2 `crates/pathways-qemu`: `VmBackend` via QMP (`qmp_capabilities`/`cont`/`query-status`/
        `quit`) + launch args; declares Tap+UserMode; env-gated (`PATHWAYS_QEMU_TEST`).
  - [x] 18.3 `crates/pathways-kata`: `VmBackend` via containerd `ctr` + the Kata runtime; declares the
        **`Oci` image kind** (distinct from the others); env-gated (`PATHWAYS_KATA_TEST`).
  - [x] 18.4 All six backends (mock, firecracker, cloud-hypervisor, qemu, kata, remote) register into
        the orchestrator's `BackendRegistry` in `build_orchestrator` with no core/API/RBAC/audit
        change — the server compiles and runs with all of them. (Req 14.5)
  - [x] 18.5 `pw-session` recording wired into `pathway-agent` via a `RecordingStream` tee (background
        drain task, never blocks the poll path); record-on captures bytes, record-off serves with no
        error. (Req 15.1–15.3)
---
type: "API Reference"
title: "Code Review Feedback"
description: "The Pathways implementation is large (8 new crates, 1 service, 2 binaries, plus extensions to rbac/audit/config/tunnel/auth/proxy and both CLIs) and is generally high quality: it c"
resource: "pathways/code_review_feedback_2026_06_25_11_20_17.md"
tags:
  - "pathways"
  - "code"
  - "review"
  - "feedback"
  - "2026"
  - "summary"
timestamp: "2026-06-30T22:30:32Z"
---
# Code Review Feedback

> [!summary]
> - The egress policy core (classify/domainmatches) is a pure function with a strong boundary test set — including the near-miss look-alike (evil-example.com vs example.com) and the...

## Summary

The Pathways implementation is large (8 new crates, 1 service, 2 binaries, plus extensions to
rbac/audit/config/tunnel/auth/proxy and both CLIs) and is generally high quality: it cleanly reuses
the existing tunnel/proxy/delegation/lock machinery, keeps the security-critical logic in pure
unit-tested functions, and adds no `unwrap`/`expect`/`panic` (the no-panic gate is clean). One
**blocking correctness bug** exists on the remote-backend path: the injected delegated identity is
dropped on the wire, so remote-hosted VMs would receive no credentials. A handful of suggestions
relate to real-backend resource handling and a few unenforced limits.

## Findings

### crates/pathways/src/spec.rs

- [x] [BLOCKING] `PathwaySpec.identity` is `#[serde(skip)]`, which drops the injected delegated
      identity when the spec is serialized for the remote host-agent RPC.
  - Why: `RemoteBackend::provision` sends `HostCommand::Provision(Box::new(spec.clone()))`. With
    `#[serde(skip)]`, `spec.identity` is omitted from the JSON frame, so the host agent deserializes a
    spec with `identity = None`. A real backend behind the host agent (e.g. Firecracker) then injects
    no MMDS credentials, so the in-VM agent cannot authenticate its tunnel and the Pathway is
    unreachable. The mock backend ignores `identity`, so the existing remote round-trip test did not
    catch it. Violates Requirement 5.1 (same types cross the wire) and Requirement 9.1 (the runtime
    must receive its delegated identity).
  - Fix: make the field serializable. The API-safety guarantee ("never accepted from an API body")
    does **not** depend on serde skip — `Orchestrator::create` unconditionally overwrites
    `spec.identity = Some(..)` before provisioning, so a client-supplied value is always discarded.
    Change `#[serde(skip)]` → `#[serde(default)]` and document that the overwrite is the API guard.
    Add a regression test that a provision over the host-agent RPC delivers a `Some(identity)` to the
    host-side backend.
  - References: Requirement 5.1, 9.1

### crates/pathways-firecracker/src/lib.rs, crates/pathways-cloud-hypervisor/src/lib.rs, crates/pathways-qemu/src/lib.rs

- [x] [SUGGESTION] `std::mem::forget(child)` leaks the `tokio::process::Child` (and its fds).
  - Why: `tokio::process::Child` does not kill its process on drop by default (`kill_on_drop` is
    false), so `mem::forget` is unnecessary to keep the VM running and additionally leaks the Child's
    heap allocation and any retained pipe file descriptors. Over many provisions on a long-running
    host agent this accumulates.
  - Fix: drop the child normally (the process keeps running with `kill_on_drop` false). Longer term,
    retain the `Child` (or its pid) and `wait()` it after `destroy` to reap zombies; for now replacing
    `std::mem::forget(child)` with a plain drop removes the fd leak.

### crates/pathways-remote/src/registry.rs

- [x] [SUGGESTION] `HostEntry.capacity` is stored but never consulted by `select`.
  - Why: Requirement 5.5 specifies host selection "by capability/capacity/labels"; `select` matches
    only labels, so a host advertising `capacity` is never load-bounded.
  - Fix (done): added an atomic `in_use` counter; `select` atomically *reserves* a slot (CAS loop,
    `capacity == 0` = unbounded) and skips hosts at capacity; `RemoteBackend` releases the slot on
    `destroy` and on provision failure. Test `reserve_enforces_capacity`.

### services/pathways/src/delegate.rs

- [x] [SUGGESTION] The delegated certificate TTL is the raw Pathway `ttl` with no upper bound.
  - Why: `CaDelegator::delegate` calls `ca.issue_tls(TlsCertReq { ttl, .. })` directly, bypassing the
    auth service's `TtlCaps`. A Pathway created with a very large `ttl_secs` yields an equally
    long-lived (non-renewable) delegated cert.
  - Fix (done): `CaDelegator` now clamps `ttl` to `max_ttl` (`DEFAULT_MAX_DELEGATED_TTL` = 24h,
    overridable via `with_max_ttl`). Test `delegate_clamps_ttl_to_max`.
  - References: Requirement 9.2

### services/auth/src/handlers.rs + services/pathways/src/delegate.rs

- [x] [SUGGESTION] `issue_tls_delegated` trusts the privileged caller to have constrained roles.
  - Why: a `pathways-orchestrator` credential could mint a delegated cert for any owner/roles; a
    latent escalation if that role is ever granted more widely.
  - Fix (done): both the in-process `CaDelegator` and the HTTP route now reject delegating any
    control-plane role (`admin`, `bot`, `pathways-orchestrator`, `proxy`), bounding the blast radius
    even if the orchestrator is compromised. Tests `delegate_refuses_privileged_roles_even_if_owned`
    and `delegated_refuses_privileged_roles`.

### bins/pathway-agent/src/main.rs

- [x] [NIT] A fresh SSH host key is generated per bridged connection.
  - Fix (done): the handler now generates one host key at construction and clones it per connection, so
    the Pathway's guest host key is stable for its lifetime.

### services/pathways/src/orchestrator.rs

- [x] [NIT] `delete`/reaper race surfaces a spurious `NotFound` from `store.delete`.
  - Fix (done): added `delete_record`, which treats `Err(NotFound)` as success; used by both `delete`
    and the system `teardown`.

## Positive observations

- The egress policy core (`classify`/`domain_matches`) is a pure function with a strong boundary test
  set — including the near-miss look-alike (`evil-example.com` vs `example.com`) and the
  suffix-not-subdomain case — exactly the kind of logic that must not regress.
- The `ChannelHandler` generalization of the tunnel is clean and genuinely non-breaking: the existing
  `serve_relay`/`RelayConfig` API is preserved as a thin wrapper and all prior tunnel/app/proxy tests
  stayed green.
- The orchestrator correctly fails closed everywhere (best-effort teardown + `Failed` on provision or
  readiness failure; generic `AccessDenied` for non-owners with no existence disclosure) and emits a
  distinct audit event at each gate.
- The `RecordingStream` decouples the synchronous poll path from the async recorder via a background
  drain task, so recording never blocks I/O — and record-off is a clean pass-through.
- Backend selection through `BackendRegistry` is a true drop-in: all six backends register in the
  server with no changes to the core/API/RBAC/audit, demonstrating Requirement 14.5.
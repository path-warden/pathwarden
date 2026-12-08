---
schema_version: 1
id: OKF-7WG4WXYFMBFN
type: requirement
---

# Kubernetes Integration Testing Requirements

## Problem

Pathwarden has container and Helm assets for a kind-based topology, but it lacks a measured lightweight default and a real traffic scenario proving that a connector-side client reaches a relay-side service through Pathwarden. The existing smoke checks establish workload health and registration, not end-to-end application behavior. The local environment also needs a reusable automation contract, bounded diagnostics, and explicit resource budgets before it can support a larger integration suite.

## Requirements

### Cluster lifecycle

- [REQ-001] The environment MUST create and delete a uniquely named, single-node k3d cluster without mutating host Kubernetes state outside Docker, the generated kubeconfig, and documented cache directories.
- [REQ-002] Two sequential create/run/delete cycles MUST succeed, and deletion MUST leave no harness-owned cluster, workload, container, or network bearing the run identifier.
- [REQ-003] Cleanup MUST succeed after an intentionally interrupted run without manual Docker resource deletion.

### Helm deployment boundary

- [REQ-004] The environment MUST deploy the Pathwarden control plane, connector, relay, traffic generator, and target/recorder through Helm with run-scoped values rather than a second set of hand-applied manifests.
- [REQ-005] Helm values MUST select the run-specific image tags, topology, mock endpoints, correlation identifier, and pull policies.
- [REQ-006] Existing workload security controls MUST remain effective: non-root execution, read-only root filesystems where supported, no privilege escalation, dropped capabilities, and bounded writable volumes.

### Real-use topology

- [REQ-007] The deployed topology MUST contain one Pathwarden control plane, exactly one Pathwarden connector, exactly one Pathwarden relay, one connector-side traffic generator, and one relay-side target/recorder.
- [REQ-008] Pathwarden control-plane, connector, and relay behavior MUST use the real processes and MUST NOT be replaced by mocks, in-process fakes, host processes, or direct network shortcuts.
- [REQ-009] The relay MUST advertise the target/recorder through ordinary Pathwarden configuration, and the traffic generator MUST use connector-provided Pathwarden access.
- [REQ-010] The target/recorder MUST NOT be directly exposed or routable from the traffic generator through its Kubernetes Service or Pod IP.

### End-to-end path proof

- [REQ-011] The baseline scenario MUST send a uniquely correlated HTTP request through `traffic generator -> connector -> control plane -> relay -> target/recorder -> relay -> control plane -> connector -> traffic generator`.
- [REQ-012] The traffic generator MUST receive the expected HTTP status, headers, and response body for the correlated request.
- [REQ-013] The target/recorder MUST observe the expected method, path, headers, and body exactly once for the same correlation identifier.
- [REQ-014] Connector, control-plane, and relay evidence MUST identify the exercised session or route; pod readiness alone MUST NOT count as end-to-end proof.

### Readiness and lifecycle interface

- [REQ-015] The harness MUST use bounded Kubernetes, Helm, and application readiness conditions and MUST NOT use fixed sleeps to determine readiness.
- [REQ-016] A readiness failure MUST return non-zero within the configured timeout and identify the failed condition or workload.
- [REQ-017] The local workflow MUST expose one documented entry point for a full clean run and separate idempotent entry points for setup, scenario execution, evidence collection, and teardown.
- [REQ-018] Repeating setup against an already-ready matching environment MUST be safe and MUST report which resources were reused.

### Automation harness

- [REQ-019] Every scenario MUST define stable inputs, an explicit timeout, deterministic assertions, an isolated run identifier, and machine-readable results.
- [REQ-020] Adding a scenario MUST reuse cluster and deployment lifecycle code rather than copy it.
- [REQ-021] Each run MUST report the scenario name, run identifier, duration, assertion outcomes, and artifact locations, and MUST exit non-zero when an assertion fails.
- [REQ-022] Scenario execution MUST be repeatable against an already-running environment without rebuilding the cluster.

### Failure diagnostics

- [REQ-023] On deployment or scenario failure, the harness MUST preserve bounded Helm status, relevant Kubernetes events, pod descriptions, current and previous container logs where present, workload status, scenario output, and target-recorded requests.
- [REQ-024] Evidence collection MUST complete before automatic teardown and MUST NOT require the failed cluster to remain running.
- [REQ-025] Diagnostic artifacts MUST redact join tokens, encryption keys, credential contents, passwords, and other configured secrets.

### Reproducibility

- [REQ-026] k3d, the k3s node image, Helm chart dependencies, test-support images, and Pathwarden image tags MUST be pinned.
- [REQ-027] Locally imported images MUST use immutable run-specific non-`latest` tags and explicit pull policies.
- [REQ-028] The harness MUST report every effective tool version and image reference, and unchanged sources MUST use the same pinned dependencies across runs.
- [REQ-029] A missing pinned image MUST fail explicitly rather than silently pulling `latest`.

### Local Kubernetes platform

- [REQ-030] k3d, which runs k3s nodes in Docker, MUST replace kind as the default local Kubernetes platform.
- [REQ-031] The default k3d profile MUST use one server node, no agent-only nodes, direct local image import, and no local registry on the single-run fast path.
- [REQ-032] Nonessential bundled k3s add-ons MUST be disabled when the Helm chart and integration path do not require them.
- [REQ-033] kind MUST remain only as a deliberate compatibility fallback for upstream kubeadm/Kubernetes behavior and MUST NOT create a second default workflow.
- [REQ-034] The assessment MUST record why minikube and native K3s were not selected: minikube adds unneeded driver/runtime breadth, while native K3s mutates host service and data paths.
- [REQ-035] A local comparison MUST measure k3d and the kind fallback with the same Pathwarden images and Helm release, but the comparison MUST validate budgets and compatibility rather than reopen the approved k3d default.

### Lightweight budgets

- [REQ-036] On the reference Linux amd64 workstation, with tools and the pinned k3s node image present but no cluster running, cluster creation through all workloads Ready SHOULD complete within 45 seconds.
- [REQ-037] The full baseline scenario SHOULD complete within 90 seconds, excluding Pathwarden image compilation.
- [REQ-038] A timing budget failure MUST use the median of three measured runs; ordinary functional runs MUST report timing without making host variance a functional failure.
- [REQ-039] Peak incremental resident memory for cluster containers and integration workloads SHOULD remain at or below 2 GiB, excluding the pre-existing Docker daemon baseline and image builds.
- [REQ-040] The memory measurement method and sampling interval MUST be recorded with the result.
- [REQ-041] Each Pathwarden runtime image SHOULD be at or below 50 MiB compressed and MUST contain only runtime-required files.
- [REQ-042] Each Pathwarden runtime image MUST run as non-root where supported and MUST contain no shell or package manager unless runtime behavior requires one.
- [REQ-043] The workflow MUST report runtime image sizes and contents before enforcing any smaller image threshold.
- [REQ-044] Linux amd64 MUST be supported first, and the design MUST avoid preventing later Linux arm64 support.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Requirements

- OKF-SBRP8748HSTP

## Related Designs

- OKF-D3KDAZTA28WK


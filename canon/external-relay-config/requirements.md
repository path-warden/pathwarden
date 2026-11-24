---
schema_version: 1
id: OKF-Q0G2YJMGWPPW
type: requirement
---

# External Relay Configuration Requirements

## Problem

The Pathwarden Helm chart currently authors `relay.yaml` from singular `relay.nodeName`, `relay.appName`, and `relay.appUri` values. The relay binary already accepts a complete YAML document containing proxy coordinates, relay identity, and any number of applications. The chart must instead mount an operator-owned configuration document and use that same document when automatic development/integration provisioning creates the server-side relay definition.

This feature is related to the Kubernetes integration requirements in `OKF-7WG4WXYFMBFN`, especially its Helm deployment and ordinary relay-configuration requirements.

## Requirements

### External configuration ownership

- [REQ-001] WHEN the Pathwarden chart deploys a relay THEN it MUST mount `relay.yaml` from an operator-owned existing ConfigMap and MUST NOT render or create that ConfigMap.
- [REQ-002] WHEN configuring the external relay document THEN the operator MUST provide the ConfigMap name and key through Helm values.
- [REQ-003] WHEN the relay container starts THEN the selected ConfigMap key MUST be mounted read-only at `/etc/pathwarden/relay.yaml` and passed through the relay binary's `--config` argument.
- [REQ-004] WHEN the external ConfigMap name or key is empty THEN Helm rendering MUST fail with an actionable error.
- [REQ-005] WHEN this feature replaces chart-authored relay configuration THEN the chart MUST remove the `relay.nodeName`, `relay.appName`, and `relay.appUri` interfaces without compatibility aliases.

### Single configuration source

- [REQ-006] WHEN automatic relay provisioning is enabled THEN the provisioning workload MUST derive the relay node name and complete application list from the same mounted YAML document used by the relay process.
- [REQ-007] WHEN `pathwardctl relay create` receives a relay configuration file THEN it MUST apply the relay binary's normal file parsing, defaults, validation, and application resolution semantics.
- [REQ-008] WHEN `pathwardctl relay create` receives `--config` together with explicit `--node-name` or `--app` arguments THEN argument parsing MUST reject the ambiguous invocation.
- [REQ-009] WHEN relay configuration parsing is used by both `relay` and `pathwardctl` THEN both binaries MUST consume one shared parser and resolved configuration model rather than maintain parallel schemas.

### Secret and lifecycle handling

- [REQ-010] WHEN the relay configuration is mounted THEN the join token MUST remain outside the YAML and MUST continue to enter the relay through the Kubernetes Secret-backed `PATHWARD_JOIN_TOKEN` environment variable.
- [REQ-011] WHEN an operator changes relay configuration THEN the chart MUST support rollout by changing the referenced immutable/versioned ConfigMap name; the chart is not required to watch or restart for in-place ConfigMap content changes.
- [REQ-012] WHEN the referenced ConfigMap or key is absent at runtime THEN Kubernetes readiness MUST fail within the existing bounded deployment timeout rather than silently substituting generated configuration.

### Integration and security

- [REQ-013] WHEN the k3d integration harness deploys Pathwarden THEN it MUST supply the external relay ConfigMap through Helm-owned integration fixtures and MUST NOT hand-apply the configuration manifest.
- [REQ-014] WHEN the chart and provisioning workload mount the external configuration THEN existing non-root execution, read-only root filesystem, privilege-escalation prevention, and dropped-capability controls MUST remain effective.
- [REQ-015] WHEN integration verification runs THEN it MUST prove that a multi-application external YAML registers the complete relay definition and carries traffic through at least one configured application.

## Success Metrics

TODO

## Risks

TODO

## Assumptions

TODO

## Related Requirements

- OKF-7WG4WXYFMBFN


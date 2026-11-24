---
schema_version: 1
id: OKF-Z0P3D944Q3YD
type: design
---

# Kubernetes Integration Testing Design

## Context

Pathwarden already has minimal runtime images, a Helm chart, a kind lifecycle, and a continuous TCP mock exercise. The accepted requirements replace kind with k3d as the lightweight default and require one correlated request, reusable scenario automation, bounded evidence, and measured startup, memory, and image budgets.

## User Need

A developer needs one deterministic command that creates a disposable local cluster, deploys one real connector and relay through Helm, proves traffic reaches a relay-side target and returns, preserves actionable failure evidence, and removes every run-owned resource.

## Design

### Decision summary

Use **k3d v5.9.0** as the default local cluster manager and pin its node image to
`rancher/k3s:v1.36.4-k3s1`. k3d is the replacement for kind; k3s is the Kubernetes distribution
inside the k3d node. Keep kind only as a compatibility and measurement adapter.

Retain the existing Docker image and Helm investments. Replace the two-release, continuous-TCP mock
exercise with one baseline release and one correlated HTTP request. Put the target mock in the relay
Pod and the traffic-generator mock in the connector Pod as sidecars. Pod-local networking makes the
target unreachable from the generator except through connector -> control plane -> relay.

Expose the environment through one deep harness module:

```text
deploy/scripts/integration.sh all|setup|run|collect|teardown|measure
```

The interface owns cluster lifecycle, image import, staged Helm deployment, readiness, scenario
assertions, evidence, measurement, and cleanup. Scenario implementations and cluster adapters remain
private to the harness.

## Constraints

- Preserve the existing Pathwarden control-plane, connector, relay, role, identity, and tunnel behavior.
- Deploy workload resources through Helm; do not create a parallel manifest path.
- Use one k3d server node with no registry or load-balancer container on the fast path.
- Keep secrets out of command output and artifacts.
- Keep kind only as a compatibility adapter.
- Reuse the existing `pathward-mock` image rather than adding third-party test images.

## Rationale

TODO

## Alternatives

TODO

## Accessibility

TODO

## Style Guidance

TODO

## Open Questions

TODO

## Related Requirements

- OKF-7WG4WXYFMBFN


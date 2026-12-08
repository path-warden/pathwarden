---
schema_version: 1
id: OKF-3QY5N5RBE80Z
type: design
---

# External Relay Configuration Design

## Context

The relay binary already owns a strict YAML interface for proxy coordinates, node identity, and `apps[]`. The Helm chart currently duplicates part of that interface as scalar values, writes a chart-owned ConfigMap, and repeats the same application data in the development role-setup Job. This creates two configuration sources and prevents the chart from expressing multiple relay applications.

## User Need

An operator needs to author one complete relay YAML document, store it in an existing Kubernetes ConfigMap, and have the chart mount that document without interpreting or reproducing its application configuration. Automatic development/integration registration must use that same document.

## Design

### Helm interface

The chart exposes only the external configuration reference:

```yaml
relay:
  replicas: 1
  config:
    existingConfigMap: my-relay-config
    key: relay.yaml
```

Both fields are required with Helm's `required` function. The chart deletes its relay ConfigMap template and removes `relay.nodeName`, `relay.appName`, and `relay.appUri`. The relay Deployment selects the configured key through a ConfigMap volume `items` entry and presents it read-only as `/etc/pathwarden/relay.yaml`.

The Deployment continues to invoke `relay --config /etc/pathwarden/relay.yaml` and obtain `PATHWARD_JOIN_TOKEN` from the chart Secret. The external ConfigMap name is part of the Pod template. Operators obtain deterministic rollouts by using immutable/versioned ConfigMap names; in-place content changes do not imply process reload or rollout.

### Shared configuration module

The relay file schema and resolution implementation move from the relay binary into the existing `pw-config` crate as a dedicated relay configuration module. Its interface owns:

- `RelayConfig` and `RelayApp` file types;
- `RelayOverrides`;
- `ResolvedRelay`;
- strict YAML loading;
- default application and proxy resolution;
- validation, including the at-least-one-application invariant.

The relay binary and `pathwardctl` both call this module. This is the seam at which one parser provides leverage to runtime startup and provisioning while keeping schema knowledge local.

### Automatic registration

`pathwardctl relay create` gains a `--config <path>` input mutually exclusive with `--node-name` and repeated `--app`. With `--config`, it resolves the YAML with no CLI overrides and sends the resolved `node_name` and complete `apps[]` through the existing provisioning request. Roles, token TTL, and multi-use behavior remain explicit provisioning concerns and are not added to relay YAML.

When `roleSetup.enabled` is true, its relay-provision init container mounts the same external ConfigMap and invokes:

```text
pathwardctl relay create --config /etc/pathwarden/relay.yaml --role app
```

The role-creation container remains unchanged. When `roleSetup.enabled` is false, relay definition provisioning remains operator/admin-console owned, as it is today; the chart introduces no bootstrap administrator credentials.

### Integration fixture

The k3d harness installs a small integration-only Helm fixture release that owns the test ConfigMap. The Pathwarden chart receives that ConfigMap's name. This preserves the production chart's external ownership interface and satisfies `OKF-7WG4WXYFMBFN` by keeping deployment resources under Helm rather than adding a `kubectl apply` path.

The fixture YAML contains at least two applications so the normal baseline exercises multi-application parsing and registration while routing correlated traffic through the healthy target.

## Constraints

- Preserve the join token as a Secret-backed environment variable rather than YAML content.
- Preserve the relay binary's strict parsing, defaults, validation, and CLI override behavior.
- Preserve all existing pod and container security controls.
- Keep the integration topology Helm-owned as required by `OKF-7WG4WXYFMBFN`.
- Use a clean cutover without deprecated scalar aliases.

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
- OKF-Q0G2YJMGWPPW


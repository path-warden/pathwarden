<!-- doc: reference -->
# Helm values

The values each operator chart requires, and the ones that are hard to reverse.

Each chart's README is the **authoritative** and complete values reference. This page covers what you must set, what you must not, and why — it is not a generated field list.

- [`pathwarden-cluster` README](../../../deploy/helm/pathwarden-cluster/README.md)
- [`pathwarden-kube-agent` README](../../../deploy/helm/pathwarden-kube-agent/README.md)
- [`pathwarden-connector` README](../../../deploy/helm/pathwarden-connector/README.md)

## Rules that apply to all three charts

**Identify a chart by its own `version`.** Chart versions advance independently of the product version and of each other. `appVersion` and container tags are not chart versions.

**Omit `image.ref` on a published chart** so the packaged digest is used. Override it only for a local build or your own registry, and then prefer a digest. The schemas reject `:latest` and `:dev`, because a floating tag makes the deployed revision unknowable.

**Never put secret values in a values file.** All three charts consume Secrets you create beforehand. Secret bytes do not belong in values files, shell history or version control.

**Two charts under `deploy/helm/` are integration fixtures**, not install paths: `pathwarden` and `pathwarden-integration-relay-config`. Do not substitute either.

## `pathwarden-cluster`

| Value | Meaning |
|---|---|
| `clusterName` | The cluster's own name, used in certificate subjects |
| `chartMode` | `standalone` for the supported profile |
| `publicAddr` | The advertised `host:port`. A host and port, **not** a URL |
| `service.type`, `service.port` | Normally `LoadBalancer` on 443 |
| `backend.type` | The storage backend |
| `credentials.existingSecret` | The precreated authority Secret |
| `tls.existingSecret` | The precreated browser TLS Secret |
| `persistence.size`, `persistence.storageClass` | Volume size, and class where there is no writable default |
| `workloadIssuer.trustDomain` | Required when the issuer is enabled. Set `workloadIssuer: {enabled: false}` for no issuer |

The authority Secret holds three **independent** values: `sealing-key`, `join-token` and `admin-password`. A missing `sealing-key` fails at server startup rather than at install time, so a successful install is not evidence the Secret is complete.

### Hard to reverse

`workloadIssuer.trustDomain` is pinned on a genuinely fresh cluster. A restart or reinstall on retained storage is not a new cluster and cannot repin it.

Install onto a **fresh database and volume**. The sealing derivation cannot open keys sealed by an older development build.

Deleting the namespace deletes the volume and the sealed authority with it. That destroys the cluster rather than undoing an install.

### Do not set

`highAvailability`, a manually scaled Deployment, or a shared SQLite volume. The supported profile is one writer. The two-instance profile exists for qualification only — see [Availability](../../installation/operations/availability.md).

## `pathwarden-kube-agent`

| Value | Meaning |
|---|---|
| `roles` | `app` for an application relay |
| `proxyAddr` | The control plane's advertised `host:port` |

It consumes an immutable external ConfigMap holding the relay configuration, a Secret holding the single-use join token, an immutable ConfigMap holding the cluster authority, and a private durable identity volume.

Roll immutable configuration by publishing a **newly named** ConfigMap and updating the Deployment reference. Do not mutate mounted configuration in place.

This chart grants **no Kubernetes API access**. It enrols an application relay.

## `pathwarden-connector`

Two shapes, selected by values: a standalone deployment with native application forwarding, or an opt-in application-owned Workload API sidecar exposing a private Unix socket.

The socket is deliberately not a Service. A forwarded TCP port, by contrast, is reachable by anything that can reach it and inherits the connector's access.

Each instance needs its own private durable credential directory. The join token is supplied from a secret store, never from a values file or the connector's configuration document.

## Related

- [Helm charts](../../installation/helm/index.md) — which chart installs what.
- [Cluster chart](../../installation/helm/cluster.md), [Kube agent chart](../../installation/helm/kube-agent.md), [Connector chart](../../installation/helm/connector.md).
- [Environment variables](environment-variables.md) — the generated variable reference.

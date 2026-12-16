<!-- doc: reference -->
# Cluster chart

`pathwarden-cluster` installs the standalone control plane: one server running Auth and Proxy, with its own persistent volume.

The full values surface is in the [chart README](../../../deploy/helm/pathwarden-cluster/README.md). This page covers what the chart installs, the values it requires, and the decisions that are hard to reverse. For a guided first install, follow [Deploy a cluster](../../get-started/1-deploy-a-cluster.md).

## What it installs

One server Deployment, its Service, a versioned ConfigMap and a dedicated PersistentVolumeClaim. It references Secrets you create beforehand rather than creating them, so secret values never pass through a values file.

It installs no relay and no caller-side agent. Those are the [kube agent](kube-agent.md) and [connector](connector.md) charts.

## Required values

| Value | Meaning |
|---|---|
| `clusterName` | The cluster's own name, used in certificate subjects. |
| `chartMode` | `standalone` for the supported profile. |
| `publicAddr` | The advertised `host:port`. A host and port, not a URL. |
| `service.type` and `service.port` | Normally `LoadBalancer` on 443. |
| `backend.type` | The storage backend. See [storage backends](../storage-backends.md). |
| `credentials.existingSecret` | The precreated authority Secret. |
| `tls.existingSecret` | The precreated browser TLS Secret. |
| `persistence.size` | The volume size, or `persistence.storageClass` when there is no writable default. |

`workloadIssuer.trustDomain` is required when the workload issuer is enabled. Choose a stable domain you control; it is independent of `publicAddr`. For a cluster with no workload signers, set `workloadIssuer: {enabled: false}`.

## The authority Secret

The chart consumes one Secret holding three independent values:

- `sealing-key` — derives the at-rest encryption key for the certificate authority's private keys.
- `join-token` — the bootstrap join token.
- `admin-password` — the local administrator password.

Generate all three independently. The sealing key is the one with no recovery path: **escrow its exact bytes separately from your database backups**, because a backup without it cannot be opened.

A missing `sealing-key` fails at server startup rather than at install time, so a chart that installs successfully is not evidence the Secret is complete.

## Fresh clusters only

Install onto a new database and volume. The sealing derivation cannot open keys sealed by an older development build, so pointing a release at an existing database or volume fails.

Deleting the namespace deletes the volume and the sealed authority with it. That destroys the cluster rather than undoing an install; the sealing key alone does not reconstruct it.

## Images

Omit `image.ref` for a published chart so the packaged digest is used. Set it only for a local preloaded build or your own registry, and then prefer a digest. The schema rejects `:latest` and `:dev`.

## Networking

The Service expects L4 TCP passthrough on port 443: no TLS termination, no HTTP routing, no inspection and no PROXY protocol. Pathwarden routes every protocol on one port by the ALPN value in the ClientHello, and a load balancer that terminates TLS destroys that signal. Browsers keep working while native clients fail, which is a confusing failure to diagnose if the cause is not known.

See [networking and TLS](../networking-and-tls.md).

## Not highly available

`chartMode: standalone` is the supported profile and it runs one server. The two-instance profile exists for qualification only. Read [Availability](../operations/availability.md) before treating a second pod as failover.

## Related

- [Chart README](../../../deploy/helm/pathwarden-cluster/README.md) — the complete values reference.
- [Deploy a cluster](../../get-started/1-deploy-a-cluster.md) — the guided install.
- [Server configuration](../configuration/server.md) — the configuration the chart renders.
- [Production checklist](../production-checklist.md) — what to settle before relying on it.

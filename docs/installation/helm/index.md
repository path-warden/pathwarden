<!-- doc: landing -->
# Helm charts

Three operator charts install Pathwarden. Each owns one component and nothing else, which is what keeps the authority out of the workload clusters.

- [Cluster chart](cluster.md) — `pathwarden-cluster`, the standalone control plane running Auth and Proxy in one server with persistent storage.
- [Kube agent chart](kube-agent.md) — `pathwarden-kube-agent`, a dedicated application relay for a workload cluster.
- [Connector chart](connector.md) — `pathwarden-connector`, a caller-side connector with native application forwarding, or an application-owned Workload API sidecar.

## Which chart installs what

| Chart | Installs | Does not install |
|---|---|---|
| `pathwarden-cluster` | The control plane and its authority | Any relay or caller-side agent |
| `pathwarden-kube-agent` | An application relay, serving registered applications | A caller-side connector, or any Kubernetes API access |
| `pathwarden-connector` | A caller-side connector, or a sidecar | Anything that serves an application |

The division matters more than it looks. Installing the agent chart in a Kubernetes cluster enrols an **application** relay; it does not grant users access to that cluster's Kubernetes API. Those are separate capabilities with separate enrolment.

## The supported deployment path

Kubernetes with these three charts is the supported way to deploy Pathwarden. Other directories under `deploy/` are not install paths: they build the images these charts use, drive local integration tests, or manage a specific resource against a cluster that already exists.

## Two charts are fixtures, not install paths

`deploy/helm/pathwarden` and `deploy/helm/pathwarden-integration-relay-config` are local integration fixtures. They exist to exercise the traffic path in tests, and they are not supported operator installs. Do not substitute either for the charts above.

The three install charts are distinguishable by having an `appVersion` tied to the product, a README and an `examples/` directory. The fixtures have none of those.

## Versions

Chart versions advance independently of the product version and of each other. Identify a chart by its own `version`, not by `appVersion` and not by a container tag.

Omit `image.ref` overrides when installing a published chart, so the packaged digest is used. Override it only for a local build or your own registry, and then with a digest.

## Not highly available

None of these charts installs a highly available deployment. The supported profile is one server. A second pod, a PostgreSQL backend or a healthy TCP listener does not establish failover or session migration — see [Availability](../operations/availability.md) for what has actually been qualified and what has not.

Start every install from a fresh database and volume. The certificate-authority sealing derivation cannot open keys sealed by an older development build.

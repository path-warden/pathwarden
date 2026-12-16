<!-- doc: reference -->
# Kube agent chart

`pathwarden-kube-agent` installs a dedicated application relay for a workload cluster.

The full values surface is in the [chart README](../../../deploy/helm/pathwarden-kube-agent/README.md). For the procedure, follow [Connect a resource](../../get-started/2-connect-a-resource.md).

## What it installs

One relay workload that dials out to the control plane, serves the applications named in its configuration, and bridges authorized traffic to their upstreams.

It installs **no** caller-side connector, and it grants **no** Kubernetes API access. This is the most common misreading of the chart: installing it inside a Kubernetes cluster enrols an *application* relay in that cluster. It does not make the cluster's API server reachable through Pathwarden, which is a separate capability with separate enrolment.

## What it owns

The cluster chart owns the authority. This chart owns only the relay workload. It must never be given an administrator role, and it must never mount the server's authority Secret.

## Inputs it expects

| Input | Form | Notes |
|---|---|---|
| Relay configuration | An immutable external ConfigMap | The exact bytes the relay runs with |
| Join token | A Secret | Single-use, scoped, kept out of values files |
| Cluster authority | An immutable ConfigMap holding the public CA | What the relay pins the control plane against |
| Identity | A private durable volume | Holds the relay's own credential after joining |

Set `roles: app` for an application relay. Set `proxyAddr` to the control plane's advertised `host:port`.

## Enrol the bytes you reviewed

The relay should enrol with the exact configuration it then runs. Read the configuration back from the immutable ConfigMap before minting the token, rather than enrolling a working copy from an operator's machine. Enrolling one configuration and running another means the registered applications are not the ones that were reviewed, and nothing externally visible reveals the difference.

Application URIs must be reachable **from the relay's network**, not from your workstation.

## Registration is not authorization

Enrolling the relay authorizes the relay. It does not authorize the callers that will use it. A registered application is reachable only by identities whose role grants it, so a successful registration and a Ready pod prove nothing about access.

Prove the access decision with two registered applications served by the same relay, one granted and one not. Because both travel the same tunnel, the difference in outcome can only come from the policy evaluation.

## Identity is durable

The private identity volume holds the relay's credential. Deleting it means the relay cannot rejoin with its old identity, and a new single-use token is required. Join tokens are not reusable even if you still hold the bytes.

## Related

- [Chart README](../../../deploy/helm/pathwarden-kube-agent/README.md) — the complete values reference.
- [Connect a resource](../../get-started/2-connect-a-resource.md) — the enrolment procedure.
- [Relay configuration](../configuration/relay.md) — the configuration surface.
- [Joining](../../core-concepts/joining.md) — how enrolment works and why the first credential matters.

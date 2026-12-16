<!-- doc: reference -->
# Connector chart

`pathwarden-connector` installs a caller-side connector: either a standalone deployment with native application forwarding, or an opt-in configuration for an application-owned Workload API sidecar.

The full values surface is in the [chart README](../../../deploy/helm/pathwarden-connector/README.md).

## What it installs

A connector that holds a bot identity, obtains per-application credentials, and optionally forwards a local TCP port into the cluster.

It serves nothing. A connector **consumes** an application; a [relay](kube-agent.md) **serves** one. They have separate identities, and a connector must never be given a relay's join token.

## Two shapes

**Standalone deployment.** The connector runs as its own workload and binds a local TCP listener per forwarded application. A calling service connects to that local port and needs no TLS or proxy awareness of its own: the connector owns the authenticated tunnel, verifies the proxy certificate against the cluster authority on every connection, and reloads credentials so renewals are picked up without a restart.

**Workload API sidecar.** The connector runs beside the application and exposes credentials over a private Unix socket. The socket is deliberately **not** a Service: it is reachable only within the pod, so credentials are not exposed to the cluster network. This shape is opt-in and application-owned.

## Bot identity, not a relay token

A connector joins with a bot identity whose assumable roles are recorded server-side. `pathwardctl relay create` emits a node or relay token, which is the wrong credential for a connector and will not grant it application access.

The roles a connector may assume are an operator decision made when the bot record is written. The workload cannot widen them later, because the subset check runs against server-side state rather than against the request.

## Forward listeners bind all interfaces by default

This is the detail most worth knowing before deploying a connector.

A `forwards:` entry in the configuration file takes only an application name and a port, and the connector binds it on **`0.0.0.0`** — every interface. There is no bind-address field in that form.

```yaml
forwards:
  - app: grafana
    port: 9100
```

To bind a specific address, use the `--forward` flag instead, which takes `app=host:port` and overrides the file's `forwards` list entirely:

```sh
connector --config connector.yaml --forward grafana=127.0.0.1:9100
```

A forwarded port is an **unauthenticated** entry point into the cluster for anything that can reach it: the connector presents its own application certificate on every connection, so whatever connects to that local port inherits the connector's access. Binding it on all interfaces in a shared network gives away the property the connector exists to provide.

Bind loopback unless a wider bind is a deliberate, reviewed decision, and remember that doing so requires the flag form rather than the file form. A forwarded application must also appear in `apps`.

## Credentials on disk

Each instance needs a private durable directory for its credentials, the cluster authority to pin against, a scoped application role, and a tested renewal. Give every instance its own directory; sharing one between instances defeats the per-instance theft-lock marker that makes a copied credential detectable.

## Related

- [Chart README](../../../deploy/helm/pathwarden-connector/README.md) — the complete values reference.
- [Connector configuration](../configuration/connector.md) — the configuration surface.
- [Workload Identity](../../workload-identity/index.md) — bot identities and credential delivery.
- [Identities](../../core-concepts/identities.md) — the three-hop machine chain and why each hop gives something up.

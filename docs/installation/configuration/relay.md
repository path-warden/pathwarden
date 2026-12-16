<!-- doc: reference -->
# Relay configuration

The relay's configuration names the control plane it dials and the applications it serves. The annotated example is [`examples/config/agent.yaml`](../../../examples/config/agent.yaml), and the full field reference is in the [configuration examples README](../../../examples/config/README.md).

## One document, two uses

The same document is passed to `relay --config` and to `pathwardctl relay create --config`. That is deliberate: the configuration you enrol is the configuration you run.

Enrolling one document and running another means the registered applications are not the ones that were reviewed, and nothing visible from outside reveals the difference. In Kubernetes this is why the document is read back from the immutable ConfigMap before the join token is minted.

## Shape

```yaml
version: v2
pathwarden:
  nodename: app-agent-1
  proxy_server: "access.example.test:443"
  proxy_sni: access.example.test
app_service:
  apps:
    - name: web
      uri: "http://127.0.0.1:8080"
    - name: metrics
      uri: "http://127.0.0.1:9090"
```

| Field | Meaning |
|---|---|
| `version` | The document version. Do not mix `v1` and `v2` shapes. |
| `pathwarden.nodename` | This relay's name, which appears in its certificate subject. |
| `pathwarden.proxy_server` | The control plane's advertised `host:port`. |
| `pathwarden.proxy_sni` | The SNI presented to the proxy. It must match the proxy certificate. |
| `app_service.apps[].name` | The application name callers request. |
| `app_service.apps[].uri` | The upstream address, `http://` or `tcp://`. |

## Upstream addresses are relative to the relay

An application URI must be reachable **from the relay's network**, not from your workstation. A URI of `http://127.0.0.1:8080` means loopback on the relay, which is usually correct for a sidecar-style deployment and usually wrong if you copied it from a local test.

Check reachability from inside the relay's namespace when an application registers but connections fail.

## Scheme decides the bridging

A `tcp://` upstream is copied bidirectionally, with no interpretation of the bytes. An `http://` upstream goes through an HTTP reverse proxy that injects a per-request JWT and forwarding headers, so an upstream that speaks HTTP can learn who the caller is without speaking any Pathwarden protocol.

Choose `tcp://` for anything that is not HTTP, including database protocols. Pathwarden forwards those as opaque TCP; it does not understand them, so there is no per-query auditing.

## The token is not in this file

The join token is never a field in the relay configuration. `pathwardctl relay create` emits it separately, and it is supplied to the running relay as a Secret or environment value. Keep it out of values files, shell history and version control.

## Registration authorizes the relay only

A registered application is reachable only by identities whose role grants it. Registration and access are separate decisions, so a successful `relay ls` listing proves the relay enrolled, not that anyone can reach it.

## Related

- [`examples/config/agent.yaml`](../../../examples/config/agent.yaml) — the annotated example.
- [Kube agent chart](../helm/kube-agent.md) — installing a relay in Kubernetes.
- [Connect a resource](../../get-started/2-connect-a-resource.md) — the enrolment procedure.
- [relay CLI reference](../../reference/cli/relay.md) — the command-line surface.

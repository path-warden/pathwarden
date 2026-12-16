<!-- doc: reference -->
# Connector configuration

The connector's configuration names the control plane, the bot identity it joins as, the applications it obtains credentials for, and any local forwards. The annotated example is [`examples/config/connector.yaml`](../../../examples/config/connector.yaml).

## Shape

```yaml
proxy_addr: "access.example.test:443"
proxy_sni: "access.example.test"
ca_pem: "/etc/pathwarden/ca-cert.pem"
bot_name: "bot-1"
destination_dir: "/var/run/pathwarden"
renew_secs: 1800
apps:
  - name: grafana
    roles: [app]
  - name: db
    roles: [app, reader]
```

| Field | Meaning |
|---|---|
| `proxy_addr` | The control plane's `host:port`. |
| `proxy_sni` | The SNI presented on the forward path. It must match the proxy certificate. |
| `ca_pem` | The cluster authority, provisioned out of band. It is never fetched unverified. |
| `bot_name` | The bot identity to join as. Required. |
| `destination_dir` | Where short-lived credentials are written, as `<destination_dir>/<app>/`. |
| `renew_secs` | The renewal interval, in seconds. |
| `apps[].name` | The application to obtain a credential for. Allowed characters are `A-Za-z0-9_-`. |
| `apps[].roles` | The roles to impersonate for that application. |

Command-line flags override any field set in the file.

## The token is never in this file

The join token is a secret and is deliberately **not** read from the configuration. Pass it with `--token` or `PATHWARD_JOIN_TOKEN`.

## Roles are bounded by the bot record

The `roles` listed for an application are what the connector will **request**. They are not what it is granted. The requested roles must be a subset of the server-authoritative bot record written when the bot joined, and the check runs against that server-side state rather than against the request.

So listing a role here that the bot record does not authorize fails at issuance. Widening access is an operator action on the bot record, not a configuration change in the workload.

## Forward listeners bind all interfaces

A `forwards:` entry in the file takes only an application name and a port, and the connector binds it on **`0.0.0.0`** — every interface. There is no bind-address field in that form:

```yaml
forwards:
  - app: grafana
    port: 9100
```

To bind a specific address, use the flag form, which takes `app=host:port` and replaces the file's `forwards` list entirely:

```sh
connector --config connector.yaml --forward grafana=127.0.0.1:9100
```

A forwarded port is an unauthenticated entry point into the cluster. The connector presents its own application certificate on every connection, so anything that can reach that port inherits the connector's access to that application. Bind loopback unless a wider bind is a deliberate, reviewed decision.

A forwarded application must also appear in `apps`.

## Credentials on disk

Each instance needs its own private, durable `destination_dir`. Sharing one directory between instances defeats the per-instance theft-lock marker that makes a copied credential detectable.

Credentials are reloaded per connection, so renewals are picked up without restarting the connector or the service in front of it.

## Related

- [`examples/config/connector.yaml`](../../../examples/config/connector.yaml) — the annotated example.
- [Connector chart](../helm/connector.md) — installing a connector in Kubernetes.
- [connector CLI reference](../../reference/cli/connector.md) — the command-line surface.
- [Identities](../../core-concepts/identities.md) — the three-hop machine chain.

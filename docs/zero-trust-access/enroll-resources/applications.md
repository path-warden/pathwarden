<!-- doc: guide capability -->
# Enrol HTTP applications

> **Status:** Available · [Evidence](../../../services/app/)

Register an HTTP service with a relay so authorized callers reach it without a route to its network.

## How it works

A relay registers a named application mapped to an `http://` upstream. When an authorized caller asks for that name, the control plane brokers the connection down the tunnel the relay already holds, and the relay bridges it to the upstream.

For an `http://` upstream the relay does more than copy bytes. It runs an HTTP/1.1 reverse proxy that injects a per-request JWT and forwarding headers, so an application that speaks only HTTP can learn who the caller is without implementing any Pathwarden protocol. The JWT is signed by the cluster's JWT authority, and its key identifier is derived from the public key.

The application certificate presented by the caller is re-verified **on the relay**, independently of the proxy's own check, and the routing extension naming the target application is read from it. That is defence in depth: the relay does not trust the proxy's word about who is calling.

Registration authorizes the relay to serve the application. It does not authorize any caller.

## Prerequisites

- A cluster, and an enrolled relay in a network that can reach the service. See [Connect a resource](../../get-started/2-connect-a-resource.md).
- An administrator credential with the four `PATHWARDCTL_*` values set.
- The upstream host and port, reachable **from the relay's network**.
- A response marker you can recognize from the upstream: a known body, header or banner.
- A second registered application the test identity does **not** hold, so the access decision can be proven.

## Step 1 Add the application to the relay configuration

Add an entry under `app_service.apps` with an `http://` URI:

```yaml
app_service:
  apps:
    - name: web
      uri: "http://127.0.0.1:8080"
```

The URI is resolved from the relay, so `127.0.0.1` means loopback on the relay host. Application names are the identifier callers request.

[Relay configuration](../../installation/configuration/relay.md) covers the full document.

## Step 2 Re-enrol from the same bytes

The relay must enrol with the exact configuration it runs. Read the document back from its source of truth, then enrol:

```sh
pathwardctl relay create --config relay.yaml --role node,app
```

Enrolling one document and running another means the registered applications are not the ones you reviewed, and nothing externally visible reveals the difference.

## Step 3 Grant the application in a role

Add the application to a role, then create it:

```sh
pathwardctl role create --file role.json
```

Deny-by-default means an identity with no matching grant reaches nothing. Confirm every trait the role's selector reads is in the connector's trait allowlist, or the selector matches nothing.

## Step 4 Confirm the registration

```sh
pathwardctl relay ls
```

The application appears with the upstream address from the configuration you reviewed. A different name or address means the running configuration is not the enrolled one.

## Verify

A Ready pod, an issued credential and an open socket are each compatible with having no access. Only the response body and the refusal are evidence.

### Allowed

As the granted identity, request the application and reach the upstream:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name web
```

Then connect and confirm the response carries the marker that could only have come from that upstream. Check the body, not just the status: a 200 from something else is not success.

### Denied

As the **same** identity, request the second registered application:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name restricted
```

Issuance is refused with HTTP 403. Because both applications are served by the same relay over the same tunnel, the difference can only come from the access decision.

## Roll back

Remove the application from the relay configuration and re-enrol, or remove the grant from the role:

```sh
pathwardctl role rm web-client
```

Removing the grant changes what is issued next. Credentials already issued keep working until they expire; apply a lock to end them now.

## Troubleshooting

**Registered but connections fail.** The URI must be reachable from the relay's network. Check from inside the relay's namespace, not from your workstation.

**The relay registers applications you did not expect.** The enrolled configuration is the one in its source of truth, not your working copy. Read it back and compare.

**The upstream receives no caller identity.** Identity arrives as an injected JWT on `http://` upstreams only. A `tcp://` upstream is copied opaquely and carries no injected headers — see [TCP services](tcp-services.md).

**The upstream rejects the injected JWT.** The JWT authority may have been rotated. The key identifier is derived from the public key, so it changes with rotation. See [Certificate authority rotation](../../installation/operations/ca-rotation.md).

**A browser tab cannot reach an application you hold a credential for.** Browser access and native application routes are separate paths. A cookie is not evidence of native route access.

## Next steps

- [TCP services](tcp-services.md) — non-HTTP upstreams.
- [Roles](../access-controls/rbac.md) — writing the grant.
- [Audit events](../audit-and-recording/audit-events.md) — confirming both decisions were recorded.

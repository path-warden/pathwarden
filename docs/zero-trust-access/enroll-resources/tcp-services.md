<!-- doc: guide capability -->
# Enrol TCP services

> **Status:** Available · [Evidence](../../../services/app/)

Register a service that does not speak HTTP, so an authorized caller reaches it over an opaque TCP bridge.

## How it works

A `tcp://` upstream is bridged by copying bytes in both directions. The relay does not interpret the protocol, inject anything, or understand what is being carried.

That is the important difference from an [HTTP application](applications.md). An `http://` upstream gets a per-request JWT and forwarding headers so it can identify the caller; a `tcp://` upstream gets neither. The authorization decision is made before the bridge opens, and after that the connection is a pipe.

Two consequences follow, and both matter when choosing this for something sensitive:

- **The upstream cannot identify the caller.** It sees a connection from the relay. If per-caller accounting matters, it has to come from Pathwarden's audit log rather than from the upstream.
- **There is no per-operation auditing.** Pathwarden records that a connection was authorized, not what travelled through it. A database reached this way has no per-query record.

For a calling service that speaks no identity protocol, a connector completes the picture: it holds the credential and exposes a local TCP port, so the service connects to localhost and needs no awareness of Pathwarden at all.

## Prerequisites

- A cluster and an enrolled relay in a network that can reach the service.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- The upstream host and port, reachable from the relay's network.
- A recognizable response from the service — a protocol banner, a known reply to a known request.
- A second registered application the test identity does not hold.

## Step 1 Add the service with a tcp scheme

```yaml
app_service:
  apps:
    - name: records
      uri: "tcp://10.0.0.5:5514"
```

The scheme decides the bridging. `tcp://` means opaque copying; there is no partial interpretation.

## Step 2 Re-enrol the relay from the same bytes

```sh
pathwardctl relay create --config relay.yaml --role node,app
```

## Step 3 Grant it in a role

```sh
pathwardctl role create --file role.json
```

## Step 4 Bind a connector forward for an agnostic caller

If the caller cannot obtain a credential itself, run a connector beside it with an explicit loopback forward:

```sh
connector --config /etc/pathwarden/connector.yaml --forward records=127.0.0.1:5514
```

The explicit `--forward` is what binds loopback. A `forwards:` entry in the configuration file binds `0.0.0.0` instead, which exposes the port to anything that can reach the host. Whatever connects to that port inherits the connector's access to that service.

## Verify

An opened connection is not evidence. A bridge that connects and immediately closes looks identical to a working one at the socket level.

### Allowed

From the consumer environment, connect and exchange something you can recognize:

```sh
curl --fail --noproxy '*' http://127.0.0.1:5514/
```

Use whatever client suits the protocol; the requirement is a reply that could only have come from that upstream. For a protocol with a banner, the banner is sufficient.

### Denied

Request the second registered service, which the identity does not hold:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name restricted
```

Issuance is refused. Both services are reachable from the same relay, so the difference is the access decision rather than connectivity.

## Roll back

Remove the entry and re-enrol, or stop the connector. Removing a grant affects the next issuance; a lock ends credentials already held.

## Troubleshooting

**The connection opens and immediately closes.** The relay reached the upstream and the upstream refused, or the address is wrong. An opened socket proves the bridge, not the service.

**The upstream logs show the relay, not the caller.** Expected. A `tcp://` bridge injects nothing. Use Pathwarden's audit log for per-caller records.

**You need per-query auditing for a database.** A TCP bridge cannot provide it, because the protocol is not interpreted. Protocol-aware database access is [not available](databases.md).

**The forwarded port is reachable from other machines.** The file's `forwards:` binds `0.0.0.0`. Use the `--forward app=127.0.0.1:port` flag.

**TLS fails through the bridge.** The upstream's own TLS is end-to-end through an opaque bridge. The name the client validates is the upstream's, and the bridge does not rewrite it.

## Next steps

- [HTTP applications](applications.md) — when the upstream speaks HTTP and should know the caller.
- [Connector configuration](../../installation/configuration/connector.md) — forwards and credential directories.
- [Databases](databases.md) — why protocol-aware database access is a separate thing.

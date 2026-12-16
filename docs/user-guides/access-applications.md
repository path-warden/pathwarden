<!-- doc: guide -->
# Access applications

Reach an HTTP or TCP application that a relay serves, as a person or as a service.

## How it works

An application is a name registered by a relay, mapped to an upstream address the relay can reach. When you are authorized, the control plane brokers your connection down the tunnel the relay already holds.

There are two ways to reach one, and they prove different things:

- **A credential for the application.** `pathward app --name <name>` returns an application credential. This proves the server authorized issuance.
- **An actual connection.** Reaching the upstream and seeing its response proves the whole path works.

Issuance is not access. A returned credential, a browser cookie, a Ready pod and an open socket are each compatible with not being able to reach the application. The only evidence of access is a response that could only have come from the upstream: a known body, header or banner.

For a service that speaks no identity protocol, a connector does this on its behalf. It holds a bot identity, obtains the application credential, and bridges a local TCP port into the cluster. Whatever connects to that local port inherits the connector's access to that application.

## Prerequisites

- A current login, from [Log in](log-in.md), with `$P`, `$CLUSTER` and `$CA` set.
- An application registered by an enrolled relay, and a role that grants it.
- A **second** registered application that your role does not grant, reachable from the same relay. Without it you cannot prove the access decision.
- A response marker you can recognize from the upstream.

For the machine case you also need a separately authorized **bot** identity. `pathwardctl relay create` emits a node or relay token, which is the wrong credential; there is no bot-creation command, and the server-side impersonation facility for tests is not a provisioning procedure. If your installation has no scoped bot authority, do not move that service yet.

## Step 1 Request an application credential

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name web
```

A credential is returned for an application your role grants.

## Step 2 Reach the upstream

Connect and look for the marker. For an HTTP upstream, the relay injects a per-request JWT and forwarding headers, so the application can identify the caller without speaking any Pathwarden protocol.

Check the response **body**, not just the status. A 200 from something other than the intended upstream is not success.

## Step 3 Or run a connector for a service

For a service with its own bot identity, run the connector with an explicit loopback forward:

```sh
connector --config /etc/pathwarden/connector.yaml --forward web=127.0.0.1:9100
```

The explicit `--forward` is what limits the listener to loopback. A `forwards:` entry in the configuration file binds `0.0.0.0` instead, exposing it to anything that can reach the host.

Run it as a service account with a private, durable credential directory at mode `0700`, the authenticated authority file, and the join token injected from its secret store. Do not share a directory between instances or put a token in YAML.

## Step 4 Confirm the service reaches it

From the isolated consumer environment:

```sh
curl --fail --noproxy '*' http://127.0.0.1:9100/
```

Check the upstream marker before and after the configured renewal interval, so you know renewal works rather than assuming it.

## Verify

Both results must come from the same relay over the same tunnel, so only the access decision differs.

### Allowed

The granted application returns its expected marker:

```sh
curl --fail --noproxy '*' http://127.0.0.1:9100/
```

The response body carries the non-secret marker you expect from that upstream.

### Denied

Request the second registered application, which your role does not grant:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" app --name restricted
```

Issuance is refused, returning HTTP 403. Because both applications are served by the same enrolled relay and are reachable from it, the difference in outcome can only come from the policy evaluation.

For the machine case, confirm that a wrong authority, a disallowed impersonation role and an unauthorized application each fail to yield usable credentials.

## Roll back

Stop the connector, or log out and remove local credentials:

```sh
pathward --proxy-addr "$P" --cluster "$CLUSTER" profile cleanup
```

This removes certificates, keys, trust and pending local operation state. It is local deletion only and does not revoke a credential someone else holds a copy of. [Log in](log-in.md#revocation-and-evidence) covers proving revocation.

## Troubleshooting

**Issuance succeeds but nothing connects.** The application URI must be reachable from the **relay's** network, not from your workstation. Check it from inside the relay's namespace.

**A browser tab cannot reach an application you hold a credential for.** Browser access and native application routes are separate paths. A cookie or a JWT does not establish that a browser tab reaches the route.

**The connector returns 403 for its application.** The bot record does not authorize the role the connector is requesting. The subset check runs server-side; widening it is an operator action on the bot record, not a change in the workload.

**The forward is reachable from other machines.** The configuration file's `forwards:` binds `0.0.0.0`. Use `--forward app=127.0.0.1:port`.

**Credentials stop working at the renewal interval.** Check the upstream marker across a renewal. An expired credential cannot keep an existing forward alive or open a new one.

**Two instances interfere.** Each needs its own private credential directory. Sharing one defeats the per-instance marker that makes a copied credential detectable.

## Next steps

- [Access SSH](access-ssh.md) and [Access Kubernetes](access-kubernetes.md).
- [Connector configuration](../installation/configuration/connector.md) — the full configuration surface.
- [Troubleshooting](troubleshooting.md).

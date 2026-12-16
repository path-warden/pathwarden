<!-- doc: guide capability -->
# Workload API sidecar

> **Status:** Available · [Evidence](../../crates/connector/)

Deliver credentials to an application over a private socket inside its own pod.

## How it works

The sidecar runs beside the application and exposes credentials over a **private Unix socket**. The socket is deliberately **not** a Service: it is reachable only within the pod, so credentials are never exposed to the cluster network.

That is the difference from the forwarding shape of the same component. A [connector forward](../installation/configuration/connector.md) binds a TCP port and anything reaching it inherits the connector's access; a sidecar socket is confined to the pod and is claimed by a specific process.

Claiming is checked by **kernel-observed non-root peer UID**. Issuance carries that UID, so an arbitrary process on the host cannot claim a credential meant for the application, and a root-owned claimer is refused.

This shape is **opt-in and application-owned**. The application's own deployment declares it, rather than an operator attaching it from outside — which matters because the application is what must read the socket and refresh from it.

## Prerequisites

- A workload identity and an enrolled bot, from [Get started](getting-started.md).
- An application that can read credentials from a Unix socket and reload them.
- A pod spec you control, to add the sidecar to.
- A non-root UID for the application process.
- The trust domain's public bundle at whatever will verify the application's credentials.

The application must tolerate short lifetimes: five minutes for a JWT, fifteen for X.509. A process that reads a credential once at startup is not a candidate for this.

## Step 1 Add the sidecar to the pod

Use the connector chart's sidecar configuration, which is opt-in. Declare the socket path and the applications the sidecar obtains credentials for.

## Step 2 Give the sidecar its own credential directory

Each instance needs a private, durable directory at mode `0700`. Credentials are written per application beneath it. Do not share a directory between instances; that defeats the per-instance theft marker.

## Step 3 Run the application as a non-root UID

The peer UID is kernel-observed and must be non-root. Set the application's UID explicitly rather than relying on an image default.

## Step 4 Read and refresh from the socket

Have the application read its credential from the socket and refresh before expiry. Credentials are reloaded per connection on the connector side, so a renewal does not require restarting either container.

## Verify

### Allowed

The application obtains a credential from the socket and uses it successfully against a verifier that checks the expected peer SPIFFE ID:

```sh
pathwardctl workload diagnostics freshness
```

Confirm it also works **after** a renewal interval, not only at startup. A credential that works once and fails five minutes later is the common failure for this shape.

### Denied

1. A **root-owned** process claiming the socket is refused, because the peer UID must be non-root.
2. A **different process** on the host cannot claim the application's credential.
3. The socket is **not reachable from outside the pod**. Confirm no Service exposes it.
4. An **expired** credential is refused rather than silently renewed by the verifier.

The third is worth checking explicitly rather than assuming, because exposing the socket as a Service would be an easy and silent mistake.

## Roll back

Remove the sidecar from the pod spec and redeploy. Lock the bot first if the credential should stop being issued immediately:

```sh
pathwardctl workload bot lock --name payments-api --reason "sidecar removed"
```

Credentials already delivered remain valid until they expire — minutes, not hours, but not instant.

## Troubleshooting

**The application cannot claim a credential.** The peer UID must be non-root and must be the application's. Check the UID actually running, not the image default.

**It works at startup and fails later.** The application is not refreshing. Lifetimes are five minutes for a JWT and fifteen for X.509, and both can be shorter.

**The socket is unreachable.** It is a private Unix socket inside the pod, not a Service. Confirm the mount path matches on both containers.

**Credentials appear for the wrong application.** Each application has its own output directory beneath the destination directory. Check the layout.

**A forwarded TCP port behaves differently.** It does. A forward binds a port and inherits the connector's access to that application; the sidecar confines delivery to the pod. They are different shapes of the same component.

**Verification fails after a key rotation.** The verifier holds the old bundle. External verifiers are not covered by managed acknowledgements. See [Signer rotation and restore](signer-rotation-and-restore.md).

## Next steps

- [X.509 and JWT credentials](x509-and-jwt-credentials.md) — what the application receives, and how to verify it.
- [Connector configuration](../installation/configuration/connector.md) — the forwarding alternative and its exposure.
- [Connector chart](../installation/helm/connector.md) — installing either shape.

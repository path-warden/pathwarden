<!-- doc: reference -->
# Networking and TLS

Pathwarden exposes exactly one port and routes every protocol on it by ALPN. Most networking problems with a Pathwarden install come from something in front of that port interfering with the TLS handshake.

## One port, routed by ALPN

The proxy reads the ALPN protocol from the ClientHello **before** completing the handshake, then selects one of two TLS configurations:

| ALPN | Configuration | Used by |
|---|---|---|
| `pathward-tunnel-tls` | Requires and verifies a client certificate | Relays and connectors registering |
| `pathward-auth`, `pathward-proxy-*`, `h2`, `http/1.1` | Client certificate optional | The auth API, bridged access, browsers |

An unknown ALPN protocol is dropped rather than guessed at.

## The load balancer must pass TCP through

The endpoint in front of port 443 must do **L4 passthrough only**:

- No TLS termination.
- No HTTP routing.
- No inspection.
- No PROXY protocol.

It must forward to the Service's port 443.

Terminating TLS destroys the ALPN signal the proxy depends on. The resulting failure is asymmetric and confusing: browsers keep working, because they negotiate `h2` or `http/1.1` and the terminating proxy re-offers those, while every native client fails. An engineer looking at a working web console will not naturally suspect the load balancer.

The check for this is explicit. A native connection must report both a verified certificate **and** `ALPN protocol: pathward-auth`. A verified certificate with no ALPN protocol means something in the path is terminating TLS.

## Two independent trust paths

Browser access and native client access verify different things, and verifying one says nothing about the other.

**Browsers** verify an ordinary web certificate covering the advertised DNS name, supplied as a TLS Secret.

**Native clients** verify the cluster's own certificate authority, obtained out of band and fingerprint-checked through an administrative channel you already trust. Reading the fingerprint from the connection you are about to establish proves nothing.

Both are verified separately during installation for this reason.

## The advertised address

`publicAddr` is `host:port`, not a URL. It is what clients are told to connect to and what appears in certificate material, so it must be the address that actually reaches the Service through the load balancer.

The SPIFFE trust domain for workload identities is chosen independently of `publicAddr`. It is a naming scope, not a network address, and it should be a stable domain you control.

## Post-quantum signatures

New clusters use ML-DSA-87 for the private TLS and recovery certificates. A client that supports TLS 1.3 but not that algorithm fails against the private PKI at the handshake.

This is why client and server need to come from compatible revisions, and why a client upgrade is not optional when the server moves.

## No inbound rules for protected networks

Relays dial **out**. A network holding a protected resource needs no inbound rule for Pathwarden, and the protected service needs no public listener. The only inbound connection a firewall must permit is the one the relay itself makes outward.

The connector's forwarded ports are a separate matter. A `forwards:` entry in the configuration file binds `0.0.0.0`, so use the `--forward app=host:port` flag to bind loopback. A forwarded port is an unauthenticated entry point for anything that can reach it, since the connector presents its own certificate on every connection.

## Related

- [Architecture](../core-concepts/architecture.md) — why the single port works this way.
- [Certificates and trust](../core-concepts/certificates-and-trust.md) — establishing trust in the authority.
- [Cluster chart](helm/cluster.md) — the Service and TLS values.
- [Deploy a cluster](../get-started/1-deploy-a-cluster.md) — the trust verification steps.

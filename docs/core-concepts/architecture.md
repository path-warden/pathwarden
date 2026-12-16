<!-- doc: concept -->
# Architecture

Pathwarden has a control plane that decides things and a data plane that moves bytes. Three ideas shape the whole design: certificates are identity, one port serves every protocol, and resources are reached by having them reach out.

## Control plane and data plane

The control plane is a single binary, `pathward-server`, running three services under a supervisor:

| Service | Responsibility |
|---|---|
| Auth | The certificate authority, joining, credential issuance, role evaluation and audit. |
| Proxy | The single TLS ingress. It accepts every connection, decides what each one is, and routes it. |
| Debug | Health, metrics and log level, bound to localhost only. |

The data plane is the relays and connectors that run next to the protected resources, plus the client programs people and workloads run: `pathward` for users and `pathwardctl` for operators.

The codebase mirrors this split. The parity-critical logic lives in deep, heavily unit-tested library crates, and the services and binaries that wire them together are deliberately thin.

## One port, many protocols

Everything is multiplexed over a single TLS listener, by default port 443, and separated by the ALPN protocol the client negotiates. There is exactly one externally exposed port.

The proxy reads the ALPN from the ClientHello **before** completing the handshake, then selects one of two pre-built TLS configurations:

- The **tunnel** protocol `pathward-tunnel-tls` selects a configuration that requires and verifies a client certificate. This is full mutual TLS, and it is how relays and connectors register.
- Every **open** protocol — `pathward-auth`, the `pathward-proxy-*` family, `h2` and `http/1.1` — selects a configuration where the client certificate is optional, so ordinary browsers can connect.

An unknown ALPN protocol is dropped rather than guessed at. The accepted stream is then routed by protocol: the auth API, the web interface, a registering relay, or a bridged application, SSH or Kubernetes connection.

The practical consequence is that a load balancer in front of Pathwarden must pass TCP through untouched. Terminating or inspecting TLS destroys the ALPN signal the proxy depends on, which is why native clients fail while browsers appear to work.

## Reach in by reaching out

Protected resources never accept inbound connections from Pathwarden. A relay deployed next to the resource dials **out** to the proxy, and inside that single mutually authenticated stream the relationship inverts: the proxy becomes an SSH client and the relay an SSH server, and the proxy opens channels toward it.

```text
          ┌─────────── pathward-server (control plane) ──────────┐
 users →  │ :443 Proxy ingress, ALPN-routed                      │
 browsers │   ├─ pathward-auth         → Auth: CA, join, RBAC    │
 pathward │   ├─ h2 / http/1.1         → Web interface and SSO   │
 pathwardctl│ ├─ pathward-tunnel-tls   ← relays register (mTLS)  │
          │   └─ pathward-proxy-*      → bridged into a channel  │
          └───────────────────────┬─────────────────────────────┘
                                  │ reverse SSH tunnel inside one mTLS stream
          ┌───────────────────────┴─────────────────────────────┐
 firewalled│ relay / connector — OUTBOUND dial only             │
 network   │ bridges channels → upstream, SSH host, Kubernetes  │
          └─────────────────────────────────────────────────────┘
```

The inner SSH authentication is deliberately `none`. That is not an oversight: the outer require-and-verify client certificate is what authenticates the relay, and the application certificate carried inside each channel is independently re-verified on the relay as defence in depth.

## How a user reaches an application

The path is worth following once, because it shows where each decision is made.

1. The client opens port 443 with the application proxy ALPN, presenting an application certificate.
2. The proxy accepts, picks a relay from its pool, and opens an SSH channel toward it, writing the certificate as a length-prefixed header.
3. The relay reads that header, re-verifies the certificate against the cluster authority, and extracts the routing extension naming the target application.
4. The relay connects the upstream and bridges. A `tcp://` upstream is copied bidirectionally; an `http://` upstream goes through an HTTP reverse proxy that injects a per-request JWT and forwarding headers.
5. Bytes flow from user to proxy to channel to relay to upstream, and back.

Authorization is decided twice along that path: once when the certificate was issued, and again when the relay re-verifies it. Neither decision reads anything from a request body.

## Fail closed

The system is built to refuse rather than guess:

- Dependency failures map to 5xx or 403 responses, never to success.
- A backend error during a lock check is treated as a denial.
- An unknown ALPN protocol is dropped.
- Role evaluation is deny-by-default with deny precedence.
- Join tokens are single-use and rate-limited.

The workspace forbids unsafe code entirely, and `.unwrap()`, `.expect()` and `panic!` are prohibited outside tests and enforced by a script in CI.

## Where to go next

- [Certificates and trust](certificates-and-trust.md) covers the credential classes and how trust is established.
- [Identities](identities.md) covers who the actors are and how a workload becomes one.
- [Sessions and revocation](sessions-and-revocation.md) covers what happens when access is withdrawn.
- The [architecture guide](../../ARCHITECTURE.md) is the authoritative source for this material, including the crate-by-crate catalogue.

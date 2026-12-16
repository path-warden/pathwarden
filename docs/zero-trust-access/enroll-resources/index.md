<!-- doc: landing -->
# Enrol resources

Registering something so Pathwarden can broker access to it. Enrolling a resource authorizes the **relay** that serves it; it does not authorize any caller. The grant in a role is what does that.

- [HTTP applications](applications.md) — an `http://` upstream, with a per-request JWT so the application can identify the caller.
- [TCP services](tcp-services.md) — an opaque byte bridge for anything that is not HTTP. No injected identity and no per-operation auditing.
- [SSH servers](ssh-servers.md) — short-lived SSH certificates against a real SSH listener. An application relay is not an SSH server.
- [Kubernetes clusters](kubernetes-clusters.md) — API proxying, with groups from the server-side map rather than from the request.
- [Pathways](pathways.md) — ephemeral virtualized targets created on demand and destroyed after use.
- [Databases](databases.md) — protocol-aware database access is not available; the alternative and its limits.

## Choosing between an application and a TCP service

The scheme in the relay configuration decides how the connection is bridged, and the difference is not cosmetic:

| | `http://` | `tcp://` |
|---|---|---|
| Bridging | HTTP/1.1 reverse proxy | Opaque bidirectional copy |
| Caller identity at the upstream | Injected per-request JWT and forwarding headers | None; the upstream sees the relay |
| Per-operation audit | No. Pathwarden records the authorization, not the requests | No |

Use `tcp://` for anything that is not HTTP, including database ports. Pathwarden will not understand the protocol, which is the trade being made.

## Proving an enrolment

A Ready pod, a successful registration and an open socket are each compatible with having no access. Every guide here verifies the same pair: one allowed request returning a marker that could only come from the upstream, and one denied request for a second resource served by the **same** relay, so the outcome can only differ by the access decision.

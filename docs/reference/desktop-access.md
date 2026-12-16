<!-- doc: status -->
# Desktop access

> **Status:** Not available

Remote desktop access — RDP, VNC or any equivalent — does not exist in Pathwarden. There is no protocol code, no client, no relay support and no roadmap claim here.

This page exists for two reasons. The capability is one people check for when comparing access products, so its absence should be findable. And the repository contains a directory called `bins/pathward-desktop`, which is **not** a remote desktop client and is easy to mistake for one.

## What is not available

- RDP, VNC or any remote desktop protocol.
- Recording or auditing of a desktop session.
- Any desktop-specific resource kind, role action or enrolment path.

A search of the whole repository for remote-desktop protocol code returns nothing. This is an absence of implementation, not an untested feature.

## What `bins/pathward-desktop` actually is

An **unshipped graphical front end for the ordinary client.** It is a Qt and QML application titled "Pathwarden approval" that shells out to the `pathward` command-line client. It offers:

- server address and certificate-authority fields;
- profile login and logout, by running `pathward login --browser` and `pathward logout`;
- local profile cleanup, by running `pathward profile cleanup`;
- an approval-review box that validates a request identifier and opens the review URL in a browser after a same-origin check.

It is a convenience wrapper around login and approval. It carries no protocol implementation of its own.

It is also **not built or shipped**: it is not a Cargo workspace member, no CI workflow builds it, no container image includes it, and it has no tests. Treat it as source that exists rather than as a component you can deploy.

## If you need desktop access

Keep it on a tool built for it. Pathwarden does not proxy desktop protocols, and a TCP forward is not a substitute: forwarding an RDP port as a [TCP service](../zero-trust-access/enroll-resources/tcp-services.md) would carry the bytes, but Pathwarden would not interpret the protocol, would record nothing about the session, and would give the far end no caller identity. Anything reaching the forwarded port would reach the host as the credential holder.

That arrangement is possible and is not recommended as a desktop-access solution. If you do it, understand it as an opaque tunnel with connection-level authorization and nothing more.

## Related

- [Capability status](../introduction/capability-status.md) — the full capability list.
- [Capability comparison](teleport-compatibility/capability-comparison.md) — how this compares for teams evaluating a switch.
- [TCP services](../zero-trust-access/enroll-resources/tcp-services.md) — the opaque bridge and its limits.

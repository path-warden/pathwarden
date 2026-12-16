<!-- doc: status -->
# Databases

> **Status:** Not available · [Evidence](../../../services/proxy/src/lib.rs)

Protocol-aware database access is not available: **no database session can be carried end to end**. Every connection offering the database proxy protocol is rejected and dropped, because the session coordinator is not wired into the live dispatch path. It fails closed by design rather than partially working.

This page records what exists and what does not, because a good deal of the machinery is built and saying "nothing is there" would be inaccurate.

## What does not work

The data path. A caller cannot reach a database through Pathwarden, so there is no forwarding loop, no upstream dial and no statement capture in operation.

Consequently there is also no per-query auditing, and no mapping of a Pathwarden identity to a database role at connection time.

MySQL is an enum variant with no codec behind it. Only PostgreSQL has any wire-protocol code.

## What is built

Four pieces exist and are tested. None of them is reachable by a caller, but they are not absent either:

**A validated resource definition model.** `DatabaseResource` carries the upstream endpoint, TLS policy, identity mapping, database-name policy, session policy and capture policy. Validation rejects insecure and under-constrained resources, the schema has no password or TLS-bypass field, and security-sensitive changes are classified as terminating existing sessions rather than applying to new ones only. Storage is compare-and-swap protected with audited create, update, disable and delete, and tombstoned deletes.

**An administrative surface.** `pathwardctl database` manages **definitions only** — `create`, `update`, `disable`, `rm` and `ls`, each a call to the auth service with optimistic-concurrency revisions. There is no `connect` or session subcommand, because there is nothing to connect to.

**A fail-closed admission sequence.** The coordinator checks revocation readiness, the certificate's database routing extension, the resource's enabled state, protocol and revision, the role grant, the lock guard, the identity mapping and the requested-database authorization, and commits a mandatory session-start audit event **before** issuing a credential. It is covered by tests. It is never constructed outside them.

**Protocol code.** A bounded PostgreSQL v3 frontend-frame parser handles the tagged frames and rejects a short declared length, a length mismatch, an oversized frame and trailing bytes before touching the payload. A separate local broker handles the startup phase: it bounds the startup packet, parses the parameters strictly, selects TLS, explicitly refuses GSSENC with no downgrade, and refuses to bind anything but loopback without an operator override. Both have tests. Neither has a caller in any shipped binary.

**A per-session credential issuer** that mints one short-lived mTLS client certificate per session from an operator-mounted authority.

## What you can do instead

Forward the database port as an ordinary [TCP service](tcp-services.md). Pathwarden authorizes **the connection** and records that it was authorized, then copies bytes without interpreting them.

That gives you deny-by-default control over who may open a connection at all, short-lived credentials instead of a distributed database password, an audit record that a named identity was authorized, and immediate teardown through a lock.

It does **not** give you any record of what was executed, nor a mapping from a Pathwarden identity to a database user — the database still authenticates whoever connects, by its own means.

If per-query auditing or database-role mapping is a requirement, a tool built for it is the right answer today.

## Note on the TCP alternative

A forwarded database port inherits the access of whatever holds the credential. If a connector exposes it, anything reaching that local port reaches the database as the connector. Bind loopback with the `--forward app=127.0.0.1:port` flag rather than the configuration file's `forwards:` entry, which binds every interface.

## Related

- [TCP services](tcp-services.md) — the opaque bridge and its limits.
- [Capability status](../../introduction/capability-status.md) — the full capability list.
- [Capability comparison](../../reference/teleport-compatibility/capability-comparison.md) — how this compares for teams evaluating a switch.

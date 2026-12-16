<!-- doc: status -->
# Databases

> **Status:** Not available

Protocol-aware database access is not implemented. There is no database protocol interpretation, no per-query auditing and no database-specific credential issuance.

This page records the current state so the absence is explicit rather than something you discover during an evaluation. [Capability status](../../introduction/capability-status.md) carries the same label alongside every other capability.

## What is not available

- Interpreting a database wire protocol.
- Per-query or per-statement audit records.
- Issuing database-native credentials, or mapping a Pathwarden identity to a database role.
- Any database-specific access control beyond reaching the port.

## What you can do instead

A database port can be forwarded as an ordinary [TCP service](tcp-services.md). Pathwarden authorizes **the connection** and records that it was authorized, then copies bytes without interpreting them.

That gives you:

- deny-by-default control over who may open a connection to the database at all;
- short-lived credentials rather than a distributed database password;
- an audit record that a named identity was authorized to connect, and immediate teardown through a lock.

It does **not** give you:

- any record of what was executed over the connection;
- a mapping from a Pathwarden identity to a database user — the database still authenticates whoever connects, by its own means;
- protection between the caller and the database once the bridge is open.

If per-query auditing or database-role mapping is a requirement, a tool built for it is the right answer today, and this is the honest reason to choose one.

## Note on the TCP alternative

A forwarded database port inherits the access of whatever holds the credential. If a connector exposes it, anything that reaches that local port reaches the database as the connector. Bind loopback with the `--forward app=127.0.0.1:port` flag rather than the configuration file's `forwards:` entry, which binds every interface.

## Related

- [TCP services](tcp-services.md) — the opaque bridge and its limits.
- [Capability status](../../introduction/capability-status.md) — the full capability list.
- [Capability comparison](../../reference/teleport-compatibility/capability-comparison.md) — how this compares for teams evaluating a switch.

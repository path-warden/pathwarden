<!-- doc: reference -->
# Storage backends

The backend holds cluster state: identities, roles, bot records, join-token usage, audit events, web session records and recording metadata. Choosing one is mostly a choice about operational shape, because the supported topology is the same either way.

## Available backends

| Backend | Crate | Typical use |
|---|---|---|
| SQLite | `crates/backend-sqlite` | A single server with a persistent volume. The default for a standalone install. |
| PostgreSQL | `crates/backend-pg` | A single writer, where you already operate PostgreSQL and want its backup and monitoring. |
| DynamoDB | `crates/backend-dynamo` | A managed key-value store, where that fits the environment better. |

A shared SQL layer (`crates/backend-sql`) sits under the relational backends, and `crates/backend` defines the interface they all implement.

## One writer, whichever you choose

The standalone cluster chart supports **one writer**. That is not a limitation of SQLite specifically; it is the supported topology.

PostgreSQL supports cross-process state coordination, so it is tempting to read it as a path to running two servers. It is not. An accepted write does not move a live relay connection, and it does not establish that a second server can safely recover recordings. Read [Availability](operations/availability.md) before changing the topology on the strength of the backend alone.

## The sealing key is not in the backend

Certificate authority private keys are sealed at rest with a key derived from `PATHWARD_ENCRYPTION_KEY`. The backend holds the sealed blobs; it does not hold the key that opens them.

Two consequences:

- Keep `PATHWARD_ENCRYPTION_KEY` **stable**, and back it up **separately from the database**. A database backup without the exact key bytes cannot be opened, which makes it not a backup.
- A restore is two artifacts, not one. [Backup and restore](operations/backup-and-restore.md) covers the procedure.

## Fresh clusters only

The seal format is for fresh clusters. A release cannot open keys sealed by an older development build, so an install points at a new database and volume rather than an existing one.

## What the backend does not decide

Authorization is not served from a cache. Admissions read authoritative policy and lock state and carry the observed revisions into the decision; a display cache cannot authorize access.

If the authority watch loses continuity, dependent admissions become unavailable **immediately** rather than falling back to the last known state. Recovery needs a positioned snapshot and validated changes, not merely a reconnected socket. One-second heartbeats and a three-second dead-peer deadline detect monitor loss, and they never license three seconds of cached authorization.

That behaviour is deliberate and it is why a backend outage looks like refusal rather than like stale permissiveness.

## Related

- [Backup and restore](operations/backup-and-restore.md) — the restore procedure and what it needs.
- [Availability](operations/availability.md) — what the qualified two-instance profile does and does not cover.
- [Server configuration](configuration/server.md) — the backend configuration surface.
- [Production checklist](production-checklist.md) — sealing-key escrow and backup verification.

<!-- doc: guide -->
# Backup and restore

Back up a standalone cluster and restore it, with the two artifacts a restore actually needs.

This is the supported standalone profile: one Pathwarden process, durable SQLite on local storage, and a separately retained sealing key. It is **not** high-availability evidence, and it does not qualify shared PostgreSQL, cross-replica relay routing or live-writer recording recovery.

## How it works

A restore needs **two** artifacts, not one: the database snapshot, and the sealing key whose exact bytes open the sealed certificate authority material. The snapshot holds the sealed blobs; it does not hold the key. Losing the key makes the authority's private material unrecoverable even when the SQLite file is completely intact.

The backup itself uses SQLite's `VACUUM INTO` API, which requires every writer to be closed first. That is why this is a cold backup: backing up a file while a writer holds it does not produce a restorable snapshot.

Three retention policies run on separate clocks, and conflating them is the usual source of surprise:

- **Database snapshot frequency and expiry** bound how much history you can recover.
- **Sealing-key custody and retention** must cover *every* snapshot you intend to restore, which is a longer window than people assume.
- **`recording.retention`** governs the live recording sweep, not backup expiry.

Because of the third, restoring an older snapshot can bring back recordings that were deleted since it was made. Apply the destination retention policy before exposing replay.

## Prerequisites

- The standalone profile: one process, SQLite on local storage. Network filesystems and multi-instance operation are unsupported here.
- The escrowed sealing key, held in a recovery location independent of the database backups.
- An isolated destination for the restore. Never point a test restore at the live database, the live recording paths or the source estate.
- For the drill, a Linux or macOS host with Cargo. The test needs no external database and no CLI binary.

## Step 1 Run the restore drill

Before relying on any of this, run the isolated integration drill from the repository root:

```sh
cargo test -p pw-backend-sqlite --test wp7_restore -- --nocapture
```

The test creates a source fixture with a real persisted TLS authority, issues the fixture identity, and writes and closes a recording. It closes every backend, authority and recording writer before executing `VACUUM INTO` into a separate snapshot artifact. It then copies that artifact to a third destination path and opens **only** the destination.

It never points the destination at the source, and it never treats a process restart as restore evidence.

## Step 2 Close every writer before backing up

Stop the process, or otherwise close every backend, authority and recording writer, then take the snapshot with `VACUUM INTO`. A snapshot taken while a writer is open is not restorable.

## Step 3 Escrow the sealing key separately

Store the exact bytes of the sealing key in a recovery location independent of the database backups. Both artifacts in one place is one artifact.

The custody window has to cover every snapshot you might restore, not just the newest one. A key rotated or discarded after an old snapshot was taken makes that snapshot unopenable.

## Step 4 Restore into an isolated destination

Copy the snapshot to a destination path that is not the source, and open only the destination. Supply the sealing key independently.

Apply the destination retention policy before exposing replay, because an older snapshot can contain recordings that have since been swept.

## Verify

The drill verifies five properties, and they are the five worth checking in any restore.

### Allowed

- The restored TLS certificate authority public material is **byte-for-byte identical** to the source.
- The independently supplied recovery key opens the authority.
- The restored authority issues a fresh app-scoped TLS credential for the requested subject and route. This is a direct issuer call, **not** an enrolled application's authenticated renewal.
- The audit event is searchable from the restored backend.
- The recording's byte payload and its cast export replay from the restored backend.

### Denied

A **wrong sealing key is rejected**. The drill checks this explicitly before supplying the correct recovery key.

That denial is the one that matters most. Without it, a restore that appears to succeed could mean the sealed material was never protected, and you would have no way to tell the difference from the outside.

## Roll back

A restore into an isolated destination changes nothing about the source, so there is nothing to roll back. That is the reason for the isolation.

If a restore has been promoted to live, going back means restoring the previous snapshot with its own matching sealing key. A Helm rollback is **not** a restore and does not undo a backend change.

## Troubleshooting

**The snapshot will not open.** Check the sealing key is the exact bytes that were in effect when the snapshot was taken, not a later one. A rotated key does not open an older snapshot.

**The backup file is corrupt or incomplete.** It was probably taken with a writer open. Close every writer, then use `VACUUM INTO` rather than copying the file.

**Recordings reappear after a restore.** Expected. `recording.retention` is the live sweep, not backup expiry, so an older snapshot contains recordings deleted since. Apply the destination retention policy before exposing replay.

**A restart appeared to fix things, so the restore looks successful.** A process restart is not restore evidence. The drill exists because the two are easy to confuse.

**The restore works but an enrolled application cannot renew.** The drill verifies a direct issuer call, not an authenticated renewal by an enrolled application. Those are different paths, and the second needs its own check.

## Recovery objectives

The drill records **no production service-level objective**. Its printed elapsed local recovery time starts when the snapshot is copied into the restored destination and ends after the restored assertions, on the local filesystem and test host.

Snapshot recovery-point is the state committed before the cold-backup boundary; writes after that boundary are intentionally outside the snapshot. These are local drill measurements, not deployment objectives.

## Next steps

- [Availability](availability.md) — what pod-loss testing proves, and the separate lifecycles of backend, sealing key and recording retention.
- [Storage backends](../storage-backends.md) — why the sealing key is not in the backend.
- [Production checklist](../production-checklist.md) — escrow and restore verification as checklist items.

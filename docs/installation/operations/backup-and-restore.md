<!-- doc: guide -->
# Standalone cold SQLite restore

This is the supported standalone profile: one Pathwarden process, durable SQLite on local storage, and a separately retained sealing key. It is not HA evidence and does not qualify shared PostgreSQL, cross-replica relay routing, or live-writer recording recovery.

## Executable drill

Run the isolated integration drill from the repository root:

```sh
cargo test -p pw-backend-sqlite --test wp7_restore -- --nocapture
```

The test creates a source fixture and real persisted TLS authority, issues the fixture identity, and writes/closes a recording. It closes all backend/authority/recording writers before executing SQLite's `VACUUM INTO` backup API into a separate snapshot artifact. It then copies that artifact to a third destination path, opens only the destination, and verifies:

- the restored TLS CA public authority is byte-for-byte identical;
- a wrong sealing key is rejected, then the independently supplied recovery key opens the authority;
- the restored CA issues a fresh app-scoped TLS credential for the requested subject and route (direct issuer call, **not** an enrolled application's authenticated renewal);
- the audit event is searchable from the restored backend; and
- the recording's byte payload and cast export replay from the restored backend.

The test uses the existing `sqlx` SQLite adapter and requires no external database or CLI binary. It never points the destination at the source and never treats a process restart as restore evidence.

## RPO/RTO labels

The test records no production SLO. Its printed elapsed local RTO starts when the snapshot artifact is copied into the restored destination and ends after restored assertions, on the local filesystem and test host. Snapshot RPO is the state committed before the cold-backup boundary: writes after that boundary are intentionally outside the snapshot. These are local drill measurements only, not deployment objectives.

Keep the source sealing key in an independent recovery location. Losing it makes the sealed CA private material unrecoverable even when the SQLite file is intact. Back up SQLite only after closing every writer; network filesystems and multi-instance operation remain unsupported for this profile.

Track three separate policies: database snapshot frequency and expiry bound recoverable history; sealing-key custody and retention must cover every snapshot you intend to restore; `recording.retention` governs the live recording sweep, not backup expiry. Restoring an older snapshot can bring back recordings deleted since it was made. Keep the restore isolated and apply the destination retention policy before exposing replay. Do not point a test restore at the live database, recording paths, or source estate.

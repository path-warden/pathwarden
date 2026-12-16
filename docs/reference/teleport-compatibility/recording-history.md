<!-- doc: reference -->
# Recording history boundary

This is a comparison boundary, not a migration recipe. The **source** is a
Teleport deployment. The **destination** is PathWarden. They have different
recording stores, keys, formats, and recovery procedures.

## Source: Teleport recording

Author this on the Teleport Auth service:

```yaml
auth_service:
  session_recording: "node"       # off | node | proxy | node-sync | proxy-sync
```

Teleport's [pinned enum](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/api/types/constants.go#L1525-L1544)
and [recording reference](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/docs/pages/reference/architecture/session-recording.mdx#L55-L83)
define exactly five values:

* `off`: session recording disabled;
* `node`: asynchronous recording at the SSH Service (the default);
* `proxy`: asynchronous recording at the Proxy Service;
* `node-sync`: synchronous recording at the SSH Service;
* `proxy-sync`: synchronous recording at the Proxy Service.

For Windows, database, and Kubernetes sessions, the service host records; the
mode changes synchronous versus asynchronous behavior rather than moving that
recording to a node or proxy.

The reference describes synchronous mode as sending each event to Auth while
the session runs, with an emission failure terminating the session. In
asynchronous mode, events are written locally and uploaded after session
completion, with retry/backoff. These are Teleport semantics only; PathWarden
does not claim equivalent node/proxy placement, synchronization, or failure
guarantees.

Preserve Teleport archives, Teleport recording keys, and the Teleport player on
the source side. Do not import Teleport archives or sealing keys into a
PathWarden destination; a `.cast` export is for offline review, not a database
migration.

## Destination: PathWarden legacy v1

PathWarden's comparable legacy v1 config is authored independently in its
`server.yaml`:

```yaml
version: v1
cluster_name: destination
recording:
  enabled: true
  failure_policy: best_effort       # or strict
  retention: 30d                     # omit for keep-forever
  max_recording_bytes: 67108864      # default: 64 MiB
```

The actual section overrides are
`PATHWARD_RECORDING_ENABLED`, `PATHWARD_RECORDING_FAILURE_POLICY`,
`PATHWARD_RECORDING_RETENTION`, and `PATHWARD_RECORDING_MAX_RECORDING_BYTES`.
Unknown keys fail startup and `max_recording_bytes` must be greater than zero.
One switch covers PathWarden's SSH and Pathway recordings. There is no
Pathwarden setting corresponding to Teleport's node/proxy placement or
`node-sync`; no cross-product synchronization guarantee should be inferred.

PathWarden records `ssh-pty`, `ssh-exec`, and `pathway` sessions through its
configured durable backend (SQLite or PostgreSQL). Its web stream and export
format is asciicast v2. Recording list/read/export is a distinct RBAC
`recording` resource and is default-deny. The implementation does not claim
video/RDP, app HTTP bodies, raw TCP app forwarding, a separate input/keystroke
stream, masking, or an external archive/SIEM protocol.

`best_effort` lets the session continue after a persistence failure and marks
the recording interrupted; `strict` refuses admission or terminates the
affected session when recording cannot continue. Exceeding
`max_recording_bytes` marks the recording truncated and does not terminate the
live session. Retention accepts a numeric duration ending in `s`, `m`, `h`, `d`,
or `w`; it deletes finalized chunks and the index and emits
`recording.deleted`. No retention value means keep forever.

Recording disabled means no recording and **no retention sweep**. Retention is
not backup expiry and cannot erase a Teleport archive, a database snapshot,
backup journal, or SIEM copy. PathWarden has no built-in WORM archive, legal
hold, external timestamp authority, or tamper-evident transcript hash chain.

## Native PathWarden restore (not Teleport import)

WP7's standalone cold restore is a native PathWarden SQLite operation. It
closes all writers, uses SQLite `VACUUM INTO`, copies the snapshot to a
distinct destination path, and opens only that destination:

```sh
cargo test -p pw-backend-sqlite --test wp7_restore -- --nocapture
```

Keep the source PathWarden sealing key in independent recovery custody when
performing this native drill. Do not point a destination at the source
database, recording path, or live writers. This proves a local SQLite restore
of PathWarden history; it does not prove Teleport archive compatibility,
PostgreSQL HA, cross-replica recording recovery, or a production RPO/RTO/SLA.

## Isolated acceptance check

Run:

```sh
test/wp8-history.sh
```

The wrapper delegates to existing tests:

* `standalone_cold_sqlite_backup_restore_preserves_authority_and_history`
  — native source snapshot to a distinct PathWarden destination;
* `durable_close_receipt_survives_retention_and_prevents_id_reuse`
  — retention lifecycle;
* `policy_owns_idle_failure_and_only_strict_stops_user_io`
  — best-effort versus strict failure behavior;
* `non_admin_denied_recordings_by_middleware` and
  `authorize_recording_grant_and_deny` — denied and granted access;
* `stream_returns_asciicast_and_audits_view` — marker playback/export and view
  audit.

`size_cap_truncates_without_killing_and_audits` covers the size cap. The script fails on missing tests. It does not prove SIEM delivery: before moving that dependency, demonstrate a durable delivery cursor, restart/retry, duplicate handling and reconciliation of gaps at the actual receiver.

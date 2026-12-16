<!-- doc: guide capability -->
# Session recording

> **Status:** Available · [Evidence](../../../crates/recording/)

Capture sessions to the backend and replay them from the console.

## How it works

Recording is a configuration section, not a console toggle. Once enabled, recordings persist to the backend and replay from the web console.

The mechanism that matters operationally is the **lease**. An active recorder renews a five-second backend lease, including when the session produces no output. Writes require the live lease and the expected owner and index revisions.

A recovery pass skips live leases and conditionally fences an expired writer before assembling an interrupted replay from **committed chunks**. The periodic scan pages through up to 256 index entries per pass, so backlog and transcript size affect recovery time.

Two consequences follow, and both are load-bearing:

- **A process kill can lose buffered, uncommitted output.** Recovery assembles committed chunks. Do not claim zero loss.
- **Old writers must be drained and stopped before an upgrade.** An old writer does not maintain the lease, and a recovery worker cannot distinguish it from an abandoned pre-upgrade recording. Never mix leased and unleased writers during a rollout or a rollback.

Recording is also weaker than audit by design. Administrative actions such as logout, deletion, lockout and remediation require accepted **security audit** evidence; recording may be best-effort unless strict recording is explicitly enabled.

The application relay is **not** a recording source.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A durable backend. Recordings persist there, so the same retention and backup considerations apply.
- A session type that produces a transcript, such as SSH.
- Console access for playback.

Three retention policies run on separate clocks: database snapshot expiry, sealing-key custody, and `recording.retention`. The third governs the live sweep, not backup expiry, so restoring an older snapshot can bring back recordings deleted since. See [Backup and restore](../../installation/operations/backup-and-restore.md).

## Step 1 Enable recording in the configuration

Recording is a configuration section, enabled in the file or by its section-override environment variable:

```toml
[recording]
enabled = true
```

It is off unless enabled, so an empty playback list on a fresh cluster is configuration rather than a fault.

## Step 2 Set retention deliberately

`recording.retention` controls the live sweep. Choose it against your obligations, and record which of the three policies it is, because it is routinely confused with backup expiry.

## Step 3 Produce a session

Open a recorded session and generate output. The recorder renews its lease throughout, including through idle periods.

## Step 4 Replay from the console

Find the session in the console and replay it. Confirm the transcript matches what you did, in order.

## Verify

### Allowed

Replay a completed session and confirm the committed transcript is present and ordered. Check the audit record for the replay as well:

```sh
pathwardctl audit --limit 20
```

A recording-view audit query should show the export for that session, which is what makes a replay accountable rather than silent.

### Denied

Confirm an identity without the recording-view grant **cannot** replay a session. Playback is an administrative capability, not something a session participant holds by virtue of having been in it.

Then confirm the interruption boundary honestly: kill a recorder mid-session and compare the recovered replay with the pre-crash **committed** prefix. Buffered, uncommitted output is expected to be absent. Measuring any client-observed tail separately is the only way to know what was lost.

## Roll back

Disable the section and restart:

```toml
[recording]
enabled = false
```

Existing recordings remain in the backend and remain replayable. Disabling recording stops new capture; it does not delete history. Removing history is a retention decision, and restoring an older snapshot can bring deleted recordings back.

## Troubleshooting

**Playback is empty on a new cluster.** Recording is off unless enabled. This is configuration, not a fault.

**An interrupted recording never recovers after an upgrade.** Old writers were probably still running during the rollout. Drain and stop every old writer first; an unleased old writer is indistinguishable from an abandoned recording.

**Recovery is slow.** The periodic scan pages through up to 256 index entries per pass, so backlog and transcript size both matter.

**Output is missing from the tail of an interrupted session.** Expected. Recovery assembles committed chunks, and a process kill can lose buffered output. Do not report zero loss.

**A session shows no transcript but the audit record exists.** Those are separate guarantees. Audit records the decision; recording captures content and is best-effort unless strict recording is enabled.

**Recordings reappear after a restore.** `recording.retention` is the live sweep, not backup expiry. Apply the destination retention policy before exposing replay.

**An application relay recorded nothing.** It is not a recording source.

## Next steps

- [Audit events](audit-events.md) — the decision record, and why it is the stronger guarantee.
- [Backup and restore](../../installation/operations/backup-and-restore.md) — the three retention clocks.
- [Upgrades](../../installation/operations/upgrades.md) — the writer drain.

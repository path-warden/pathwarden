<!-- doc: guide capability -->
# Audit events

> **Status:** Available · [Evidence](../../../crates/audit/)

Search the durable record of what happened, including the requests that were refused.

## How it works

Pathwarden writes a durable event stream to the backend. Events persist rather than living in memory, so they survive a control-plane restart — except in development mode, where the backend itself is in memory and nothing survives.

Three kinds of event carry most of the weight: identities authenticating, certificates being issued, and access decisions being made. The third is what makes a **denial** auditable. A system recording only successful logins cannot answer who was refused.

Audit is not the same thing as session recording. Audit records that a decision was made; [session recording](session-recording.md) captures what happened inside a session. Logout, account deletion, lockout and remediation invalidation all require authoritative session state **and accepted security audit evidence**, whereas recording may be best-effort unless strict recording is explicitly enabled.

That asymmetry matters: an administrative action can succeed on accepted audit evidence while a recording of the same session is incomplete.

`pathwardctl audit` searches recorded history. It is not a live tail.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set. A non-administrator is refused rather than shown an empty log.
- A cluster with a **durable** backend. Development mode holds events in memory.
- Activity to find: at minimum one allowed and one denied request from the same identity.

## Step 1 Read recent events

```sh
pathwardctl audit --limit 20
```

Read the sequence rather than individual rows. A login followed by an issuance followed by an access decision tells a story that any one of them alone does not.

## Step 2 Filter by type

```sh
pathwardctl audit --kind cert.issued --limit 20
```

`--kind` matches the event type **exactly**. Run unfiltered first and copy a type name from the results rather than guessing it.

## Step 3 Find the denial

```sh
pathwardctl audit --limit 50
```

Identify the refused request by identity and time. A denial alongside a matching allow, for the same identity, confirms the decision came from the policy evaluator rather than from something failing in the network.

The default limit is 50. Raise it before concluding events are missing.

## Step 4 Confirm durability

Restart the control plane and search again. Events from before the restart are still present, which is what distinguishes a durable log from an in-memory one. On a development-mode server this check fails by design.

## Verify

### Allowed

Find the certificate issued to the identity that was granted access:

```sh
pathwardctl audit --kind cert.issued --limit 20
```

The event exists, names that identity, and its time matches the sign-in.

### Denied

Find the refused request from an identity whose role did not grant the resource:

```sh
pathwardctl audit --limit 50
```

The refusal appears for that identity, and no certificate was issued to it for the resource it was refused. Both halves matter: the denial is recorded, and nothing was granted despite it.

Confirm the access boundary on the log itself: a non-administrator identity is **refused** the audit search rather than shown an empty result. An empty log and a refusal are different outcomes, and reading one as the other hides a permissions problem.

## Troubleshooting

**No events at all.** Confirm the credential is an administrator one. A non-administrator is refused, not shown an empty log.

**Events stop at the last restart.** The backend is in memory, so the server is in development mode. Durable audit needs a configured backend.

**The denial is absent but the allow is present.** Find where the request actually failed. A request refused by the policy evaluator is recorded; one that never reached the cluster, because of DNS or a relay tunnel, is not.

**`--kind` returns nothing.** The filter is exact. Search unfiltered and read the type names from the output.

**Fewer events than expected.** The default limit is 50.

**A spike in denials during an outage.** Expected rather than suspicious. If the authority watch loses continuity, dependent admissions become unavailable immediately rather than serving cached decisions, so an outage appears as refusal.

**An administrative action succeeded but its recording is incomplete.** Those are different guarantees. Administrative success needs accepted audit evidence; recording is best-effort unless strict recording is enabled.

## Next steps

- [Session recording](session-recording.md) — capturing and replaying what happened inside a session.
- [Locks](../access-controls/locks.md) — the audit evidence an administrative revocation requires.
- [Review audit](../../get-started/5-review-audit.md) — the Get Started walkthrough.

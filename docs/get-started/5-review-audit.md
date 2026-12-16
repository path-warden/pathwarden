<!-- doc: guide -->
# Step 5: Review audit

Read the audit events the previous steps produced, and confirm that both the allowed request and the denied request were recorded.

This follows [Set up single sign-on](4-set-up-single-sign-on.md) and completes the Get Started sequence.

## How it works

Pathwarden writes a durable event stream to the backend. Events are persisted rather than held in memory, so they survive a restart of the control plane — except in development mode, where the backend itself is in memory and nothing survives.

Three kinds of event matter for what you have just built: identities authenticating, certificates being issued, and access decisions being made. The third is the one that makes a denial auditable. A system that records only successful logins cannot tell you that someone was refused.

`pathwardctl audit` searches that stream. It filters by event type and limits how many events it returns; it is a search over recorded history, not a live tail.

## Prerequisites

- A cluster with the allowed and denied requests from [Manage access](3-manage-access.md) and [Set up single sign-on](4-set-up-single-sign-on.md) already performed. Without them there is nothing to find.
- An administrator credential, with `PATHWARDCTL_PROXY_ADDR`, `PATHWARDCTL_CERT`, `PATHWARDCTL_KEY` and `PATHWARDCTL_TRUST` set.

If you ran the earlier steps on a development-mode server that has since restarted, the events are gone. Repeat them against a cluster with a durable backend.

## Step 1 Read the most recent events

Start with everything, newest first:

```sh
pathwardctl audit --limit 20
```

Read through the result for the sequence the previous steps produced: the administrator logging in, the relay enrolling, the role being created, and the test identities authenticating.

## Step 2 Filter by event type

Narrow to one kind of event with `--kind`. Certificate issuance is the clearest place to start, because every successful access begins with it:

```sh
pathwardctl audit --kind cert.issued --limit 20
```

Each event names the identity it was issued to. Check that the test account from step 4 appears, and that the issuing time matches when you signed in.

## Step 3 Confirm the denial was recorded

Look for the refused request from step 3 or step 4. The denial is the event that proves the access decision was evaluated and recorded, not merely that the request failed somewhere in the network:

```sh
pathwardctl audit --limit 50
```

Identify the denied request by its identity and time. A denial that appears in the log alongside the matching allow, for the same identity, confirms the decision was made by the policy evaluator.

## Step 4 Check the record survives a restart

Restart the control plane, then search again. The events from before the restart are still present, which is what distinguishes a durable audit log from an in-memory one. On a development-mode server this check fails by design.

## Verify

The audit log must distinguish the two outcomes you produced earlier. If it records only one of them, it cannot be used to answer who was refused.

### Allowed

Find the certificate issued to the granted test account:

```sh
pathwardctl audit --kind cert.issued --limit 20
```

The event exists, names that identity, and its time matches the sign-in. This is the recorded form of the allowed request from step 4.

### Denied

Find the refused request from the ungranted test account:

```sh
pathwardctl audit --limit 50
```

The refusal appears for that identity, and no certificate was issued to it for the resource it was refused. Both halves matter: the denial is recorded, and nothing was granted despite it.

## Troubleshooting

**No events at all.** Confirm the credential is an administrator one; a non-administrator identity is refused rather than shown an empty log. An empty result and a refusal are different outcomes.

**Events stop at the last restart.** The backend is in memory, which means the server is running in development mode. Durable audit requires a configured backend.

**The denial is absent but the allow is present.** Identify where the request actually failed. A request refused by the policy evaluator is recorded; one that never reached the cluster, because of DNS or the relay tunnel, is not.

**`--kind` returns nothing.** The filter matches the event type exactly. Run the search without `--kind` first and read the type names from the results.

**Fewer events than expected.** The default limit is 50. Raise `--limit` before concluding events are missing.

## Next steps

- [Production checklist](../installation/index.md) covers what to settle before relying on the deployment.
- [Backup and restore](../installation/operations/backup-and-restore.md) — test recovery before you need it, since the audit log lives in the same backend.
- [Availability](../installation/operations/availability.md) documents the qualified failure behaviour and its limits.

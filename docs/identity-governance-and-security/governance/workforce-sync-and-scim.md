<!-- doc: guide capability -->
# Workforce sync and SCIM

> **Status:** Qualified offline · [Evidence](../../reference/evidence/okta-offline-acceptance.md)

Keep workforce accounts and groups in step with the identity provider, by scheduled pull, inbound SCIM, or both.

## How it works

Two independent mechanisms, and they are not equivalent.

**Pull** uses a scoped reader registration to scan the provider on a schedule. It joins application assignments to individual user status, which is why it can distinguish "not assigned" from "assigned but deactivated".

**Inbound SCIM** has the provider push create, update and deactivate events to a scoped endpoint.

The asymmetry that matters: **SCIM-only detection is limited**, because a provider suspension is not assumed to emit SCIM at all. A deployment relying on push alone can miss a suspension entirely, which is the case pull exists to cover.

Denials are durable and deliberately hard to undo by accident. Pushing `active:true` cannot clear a durable local denial, and omitting `active` never reactivates a denied account. Reactivation is an explicit operation requiring fresh provider evidence and the denial generation.

During partial scans or reader outages, the last applied observations and local denials **remain in force**. Stale observations block new managed grants and repairs, but never revocation or readback — the failure mode is refusing to widen access, not refusing to narrow it.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A scoped reader registration deployed to **every replica**, held as a deployment secret.
- For inbound SCIM, the scoped bearer credential and the provider configured to send `application/scim+json`.
- The tenant and integration names, and the current revision from `status`.

## Step 1 Deploy the reader registration

Deploy the same scoped registration to every replica. The interval defaults to 300 seconds and the stale threshold to 900, constrained so that the interval is positive and no greater than the stale threshold.

## Step 2 Schedule or trigger a scan

Pull schedules a scan on discovery and startup and needs no inbound SCIM. Trigger an immediate scan when you need one, as shown below.

## Step 3 Configure inbound provisioning, if used

Point the provider at the scoped SCIM base URL with the scoped bearer credential, and enable create, update and deactivate.

## Step 4 Handle a denial deliberately

A denied account stays denied until explicitly reactivated with fresh provider evidence. Inspect the denial record for the upstream ID and denial generation before reactivating.

## Workforce pull and inbound SCIM

`PATHWARD_OKTA_READERS` is a deployment secret containing the scoped org/app
registration, client ID, private key, public JWK, and optional CA; its interval defaults
to 300 seconds and stale threshold to 900 seconds (`0 < interval <= stale`). Deploy the
same registration to every replica. `--pull` needs no inbound SCIM and schedules a scan
on discovery/startup; an immediate scan is:

```bash
pathwardctl okta scan --tenant T --integration I --expected-revision <N>
```

A scan joins app assignments to individual user status. A missing user listing requires
an assignment lookup before denial. During partial scans or reader outages, last applied
observations and local denials remain; stale observations block new managed grants and
repairs, not revocation/readback. Restore permissions or wait for provider retry; never
clear checkpoints or edit subjects. A successful scan never automatically reactivates a
denied user.

For inbound provisioning, set the base URL to
`https://PROXY/scim/v2/okta/T/I` and use the scoped
`PATHWARD_SCIM_SCOPED_CREDENTIALS` bearer. Enable create, update, and deactivate. Send
`application/scim+json`; discovery uses the same credential. Results use one-based
`startIndex`/`count`, max 200 per page. A single `eq` filter is supported: Users
`userName`, `externalId`, or `id`; Groups `displayName`, `externalId`, or `id`.
Group members reference scoped Pathwarden User resource IDs. Bulk, sorting, password
changes, and ETags are not advertised. Duplicate create is `409`; look up the existing
resource. Omitting `active` does not reactivate a denied account.

SCIM-only detection is limited: Okta suspension is not assumed to emit SCIM. Push
`active:true` cannot undo a durable local denial; inspect `okta.subject.denied` for the
upstream ID and `denial_generation`, then use fresh provider evidence (pull status and
current assignment, or independent verification in push-only mode):

```bash
pathwardctl okta reactivate --tenant T --integration I \
  --expected-revision <N> --upstream-id USER --denial-generation <G>
```

Reactivation authorizes fresh access only; the user must sign in again.

## Reader, writer, and credential rotation

Rotate a reader by registering the replacement public JWK on the **same** Okta service
app, rolling replicas to the replacement key/`kid`, and running a cold scan that includes
an assigned user's status. Keep the old key until every replica succeeds; an empty app
cannot prove user-resource permissions. Removing the old JWK blocks new grants signed
by it but does not invalidate already-issued bearer tokens.

Rotate an inbound bearer with overlap on every replica: deploy `token=NEW` and
`previous_token=OLD`, verify discovery and a filtered Users request with NEW, then switch
the provisioning app. Remove `previous_token`, restart all replicas, and verify OLD gets
`401`; overlap has no automatic expiry.

`PATHWARD_OKTA_WRITERS` is separate from readers and must be present on every serving
replica. Restrict it to immutable allowed app/group IDs and grant only
`okta.apps.manage` or `okta.groups.manage`. Reader credentials perform preview and
independent readback; never put either private key in consent. A writer registration or
role alone does not delegate a mutation.

For a writer-key rollover, first register the replacement writer client/JWK in the same
scoped Okta app and retain the old writer registration. Deploy the replacement
`PATHWARD_OKTA_WRITERS` value to every replica, restart/roll them, and verify the
reader can independently read the exact target and that the writer is registered for
the intended immutable app/group IDs. There is no automatic writer-key promotion:
keep the old key until all replicas are confirmed, then revoke it at Okta and remove
it from deployment. Do not perform test writes during rollover unless there is a
current owner-approved request and an explicit `writes confirm` consent. If the writer
is lost during drain, fail closed: leave the integration paused, retain the obligation,
restore the same scoped writer, and repeat drain/readback; never substitute an
unscoped credential or force success.

## Verify

### Allowed

A scan completes and an assigned, active user receives their mapped access. Confirm the scan joined assignment to user status rather than reading one of them alone.

### Denied

1. A **deactivated** user is denied, and a subsequent push of `active:true` does **not** restore access.
2. A user **missing from the listing** triggers an assignment lookup before any denial, rather than being denied on absence.
3. A **wrong-tenant** request is refused.
4. A **duplicate create** returns 409 rather than creating a second resource.

The first is the important one: a durable denial that a push can clear is not a denial.

## Roll back

Stop the reader by withdrawing its registration, or disable the integration. Local denials and last applied observations persist, which is intentional — rolling back synchronization does not restore access to anyone who was denied.

Never clear checkpoints or edit subjects to recover from an outage. Restore permissions or wait for provider retry.

## Troubleshooting

**Stale observations block a change.** Stale state blocks new grants and repairs, not revocation. Restore reader permissions or wait for the provider to retry.

**A reactivated user still cannot sign in.** Reactivation authorizes fresh access only; the user must sign in again.

**A suspension was missed.** Push-only deployments cannot rely on suspension emitting SCIM. Add pull, or verify independently.

**Pagination returns unexpected results.** `startIndex` and `count` are one-based, capped at 200 per page. Bulk, sorting, password changes and ETags are not advertised.

**A filter is rejected.** A single `eq` filter is supported, on the documented attributes only.

## Next steps

- [Apps and groups](apps-and-groups.md) — assignment and permission boundaries.
- [Identity security telemetry](../security/identity-security-telemetry.md) — reading provider security signals.
- [Okta operations](../../zero-trust-access/sso/okta.md) — the login-side runbook.

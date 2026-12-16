<!-- doc: guide capability -->
# Apps and group assignments

> **Status:** Qualified offline · [Evidence](../../reference/evidence/okta-offline-acceptance.md)

Read application and group assignments from the provider, and optionally write an assignment back.

## How it works

Reading assignments and writing them are separate capabilities with separate credentials. Reading is the ordinary governance path; **write-back is optional, off by default, and needs its own consent**.

That separation is the point. A deployment that only reads can be given a read-only registration, so a compromise of the integration cannot alter who has access upstream.

Assignments observed from the provider are inputs to role mapping, not grants in themselves. An observed assignment that maps to no local role grants nothing, exactly as an unmapped group does.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A scoped provider registration with the grants the chosen direction needs: read-only for observation, and explicitly broader for write-back.
- The tenant and integration names, and the current revision from `status`.
- For write-back, recorded consent from whoever owns the upstream directory.

## Step 1 Confirm the effective grants

Verify the registration's effective grants and resource sets before relying on what you can see. A read that silently covers less than you expect looks the same as an empty result.

## Step 2 Read assignments and groups

Inventory applications, groups and assignments through the integration. Pagination and inventory limits apply as documented below.

## Step 3 Decide whether write-back is in scope

Leave write-back off unless there is a specific reason for Pathwarden to change upstream assignments. It is additional authority in the provider, and the read-only path covers governance reporting without it.

## Step 4 If enabling write-back, record consent first

Write-back changes state in the directory of record. Record who approved it and what it is scoped to before enabling it.

## Apps, groups, governance, and permissions

For observe-only governance, give the reader `okta.apps.read`,
`okta.groups.read`, and `okta.users.read` when it must resolve existing workforce
users and their status. Restrict its Okta resource set to intended targets and run:
```bash
pathwardctl okta refresh --tenant T --integration I --expected-revision <N>
pathwardctl okta policy read --tenant T --integration I --expected-revision <N>
```

Use scoped `okta_scan` for refresh and `okta_manage_rules` for policy changes. Preview
before applying; apply the whole ruleset with the current `expected_version` and
`catalog_version`. Use immutable IDs, not display names. Higher numeric priority wins;
omitting a rule retires its list. New lists need a direct member and owner. Rules affect
local access, not Okta assignments. Incomplete catalog reads do not replace the last
complete catalog.

Users request at `/web/okta`; an owner with `okta_review` decides at `/web/review` (the
requester cannot approve their own request). Approval is a local decision, not an Okta
assignment. Launch additionally requires an active workforce identity, active in-scope
app, provider-confirmed direct/inherited assignment, and validated launch URL. Review
certification uses the membership version and sets the next review six calendar months
out; removal uses `removal_version` and a reason.

## Optional assignment write-back and consent

Create the worker-only `okta-assignment-reconciler` role with an allow rule for
`okta_integration`, actions `okta_enable_writes` and `okta_cleanup`, and exact cluster,
tenant, and integration labels. Do not assign it to people. Start with a current catalog
and an owner-approved, unexpired request. Preview one exact edge:

```bash
pathwardctl okta writes preview --tenant T --integration I \
  --expected-revision <N> --kind app --id APP_ID --upstream-id USER_ID
```

Use `--kind group` for groups. Inspect immutable target/user, scope, expiry, and direct
edge ownership. Confirm with the returned preview ID as the same operator:

```bash
pathwardctl okta writes confirm --tenant T --integration I \
  --expected-revision <N> --kind app --id APP_ID --upstream-id USER_ID \
  --preview-id PREVIEW_ID
```

Confirmation records consent; it does not send a mutation. First consent enters managed
mode only for the consented edge. The worker checks edges at startup and every 30 seconds
between completed passes. `pending_readback` is not confirmation; independent reader
readback is required. Changed decision, policy, catalog, enrollment, or assignment
invalidates the plan.

## Verify

### Allowed

The integration lists the applications, groups and assignments you expect, with the effective grants confirmed rather than assumed.

With write-back enabled, a scoped assignment change takes effect upstream and is recorded.

### Denied

1. A **wrong-tenant** request is refused.
2. With write-back **disabled**, an attempt to change an upstream assignment is refused rather than silently ignored.
3. An **observed assignment that maps to no local role** grants nothing.
4. **Disable** fences pending work rather than abandoning it, and **purge** preserves a sibling tenant.

## Roll back

Disable write-back first; it is the capability with upstream effect. Then disable or purge the integration as needed.

A live-store purge does **not** erase backups or journals. Treat retention of those as a separate decision with its own sign-off.

## Troubleshooting

**An inventory looks empty.** Confirm the effective read grants and resource sets. A scoped registration that cannot see an application returns nothing rather than an error.

**An interrupted inventory lost data.** It retains its last complete snapshot without changing roles or assignment state. That is the intended behaviour.

**Write-back is refused.** It is off by default and needs its own grants and consent.

**A purge appeared not to work.** A live-store purge leaves backups and journals intact by design. Verify retention separately.

**Assignments are visible but nobody gained access.** Observed assignments are inputs to mapping. Check the role mapping and the trait allowlist.

## Next steps

- [Workforce sync and SCIM](workforce-sync-and-scim.md) — keeping accounts in step.
- [AWS assignment workflow](aws-assignment-workflow.md) — the typed assignment path.
- [Access requests](access-requests.md) — why just-in-time elevation is not available.

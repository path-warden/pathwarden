<!-- doc: guide capability -->
# AWS assignment workflow

> **Status:** Preview · [Evidence](../../../services/auth/)

A typed workflow for AWS assignments, with separate requester, reviewer and consenter roles and separate reader and writer credentials.

> [!IMPORTANT]
> This is **not** a generic just-in-time access feature, and presenting it as one would be wrong. It is a typed workflow for AWS assignments specifically. General [access requests](access-requests.md) are not available.

## How it works

Three roles participate, and they are distinct by design:

| Role | Responsibility |
|---|---|
| Requester | Initiates an assignment |
| Reviewer | Approves or rejects it |
| Consenter | Confirms the change against the directory of record |

Separating reviewer from consenter is what stops an approval inside Pathwarden from being mistaken for authority over the upstream account. The reviewer decides the request is legitimate; the consenter owns the upstream consequence.

Reading and writing use **separate credentials**. A deployment that only reports on assignments is given the reader credential, so compromising the integration cannot alter upstream state.

The workflow is typed rather than free-form: the request names an assignment, not an arbitrary resource with arbitrary justification. That is what makes it checkable, and also what makes it narrow.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- Separate reader and writer credentials for the AWS integration, scoped to what each direction needs.
- Named people, or groups, for the requester, reviewer and consenter roles. They must not all be the same person if the separation is to mean anything.
- Recorded consent from whoever owns the upstream AWS account for the writer credential's authority.

## Step 1 Scope the reader and writer credentials separately

Give the reader only read grants. Add the writer credential only if assignments will actually be changed from Pathwarden; the reporting path does not need it.

## Step 2 Assign the three roles to different principals

Configure requester, reviewer and consenter as distinct principals. Collapsing any two of them removes the control the workflow exists to provide.

## Step 3 Submit and review an assignment

A requester submits a typed assignment. A reviewer approves or rejects it. Neither step changes upstream state.

## Step 4 Consent to the upstream change

The consenter confirms, and only then does the assignment take effect against the directory of record.

## Verify

Run the narrow source checks first:

```sh
cargo test -p pw-auth aws_assignment
```

These exercise the workflow's typed transitions. They do **not** qualify a live AWS tenant, and they do not make this a generic access-request feature.

### Allowed

A request submitted by the requester, approved by the reviewer and confirmed by the consenter takes effect, and the three steps are recorded separately.

### Denied

1. A **requester approving their own request** is refused, where the roles are held by different principals.
2. A **reviewer consenting** without the consenter is refused; approval is not consent.
3. A change attempted with the **reader credential** is refused.
4. An **untyped or malformed** request is refused rather than coerced into a valid one.

The second is the control that matters most. If approval alone changed upstream state, the consenter role would be decorative.

## Roll back

Withdraw the writer credential to stop upstream changes while leaving reporting intact. That is the safe holding state.

Reversing an assignment that already took effect is a new request through the same workflow, not an undo. The upstream directory is the record, and Pathwarden does not hold a shadow copy to revert to.

## Troubleshooting

**A request cannot be approved by the person who raised it.** Correct, where the roles are separate principals. Separation is the feature.

**An approved request did not take effect.** Approval is not consent. The consenter has to confirm.

**A change is refused with an authorization error.** The reader credential cannot write. Check which credential the integration is using.

**The workflow is being asked for non-AWS resources.** It is typed to AWS assignments. It is not a general request system; see [Access requests](access-requests.md).

**A local test passed but the tenant behaves differently.** The source checks do not qualify a live AWS tenant. Record tenant evidence separately.

## Next steps

- [Access requests](access-requests.md) — why generic just-in-time elevation is not available.
- [Apps and group assignments](apps-and-groups.md) — the read and write-back boundary.
- [Platform boundaries](../../reference/teleport-compatibility/platform-boundaries.md) — what is deliberately excluded.

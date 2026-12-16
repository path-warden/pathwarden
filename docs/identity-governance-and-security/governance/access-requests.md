<!-- doc: status -->
# Access requests

> **Status:** Not available

There is no request-and-approve workflow for just-in-time access elevation. A person cannot ask for temporary elevated access and have a reviewer grant it, and there is no approval queue, no request record and no time-bounded elevation tied to one.

The role model reserves the resource kind, so the name appears in the schema. Nothing implements it.

This page exists so the absence is explicit rather than something discovered during an evaluation. [Capability status](../../introduction/capability-status.md) carries the same label.

## What is not available

- Requesting elevated access and having a reviewer approve or deny it.
- A queue, audit trail or notification path for such requests.
- Access that automatically expires at the end of an approved window, as distinct from ordinary session expiry.
- Any reviewer role or approval permission.

## The alternative

Elevation is a **role change** rather than a request. An operator assigns the role, and removes it afterwards.

Three pieces of the existing model make that workable, and knowing their limits matters more than the workaround itself:

**Short session lifetimes.** [`session_ttl`](../../zero-trust-access/access-controls/session-ttl.md) caps how long an issued credential lives, and the effective cap is the minimum across the identity's roles. A deliberately short-lived elevated role limits the blast radius without any approval machinery.

**Locks end access immediately.** Removing a role changes only what is issued next. If elevation must end now rather than at expiry, apply a [lock](../../zero-trust-access/access-controls/locks.md), which cancels live sessions.

**Group mapping moves with the directory.** Because roles come from the connector's group mapping, adding someone to a group in the identity provider grants the role at their next login. If your directory already has an approval workflow for group membership, that workflow becomes the approval path — and it is the closest thing to request-and-approve available today.

## What the alternative does not give you

Be clear about the gap when assessing it:

- **No record of the request.** The audit log records the access that followed, not who asked for it or who approved it. If that provenance is a compliance requirement, this does not satisfy it.
- **No automatic expiry of the elevation.** Removing the role is a manual step someone has to remember. A short `session_ttl` shortens each credential; it does not revoke the role assignment.
- **No separation of requester and approver inside Pathwarden.** Whoever can assign roles can assign them to themselves. If that separation is required, it has to come from the directory or from a process outside Pathwarden.

If just-in-time approval with a recorded reviewer is a hard requirement, a tool built for it is the honest answer for now.

## Related

- [Session lifetime](../../zero-trust-access/access-controls/session-ttl.md) — bounding an elevated credential.
- [Locks](../../zero-trust-access/access-controls/locks.md) — ending elevation immediately.
- [Roles](../../zero-trust-access/access-controls/rbac.md) — how assignment works.
- [Capability status](../../introduction/capability-status.md) — the full capability list.

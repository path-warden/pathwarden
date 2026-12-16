<!-- doc: guide capability -->
# Locks

> **Status:** Available · [Evidence](../../../crates/locks/)

End an identity's access now, rather than waiting for its credentials to expire.

## How it works

A lock blocks new access **and cancels live sessions**. It is the only mechanism that does the second part.

Removing a role, withdrawing an assignment, disabling a connector and rolling back a release all change what will be issued **next**. None of them invalidates a credential someone already holds. Deleting a local credential file removes one copy. A lock is what ends access.

The commit order is deliberate. Creating a lock commits the restrictive lock and the browser revocation marker **first**, then waits for audit acceptance and, for each covered live connection, an explicit acknowledgement that work stopped.

Two properties follow:

- **Missing proof does not undo the lock.** If a covered connection cannot be confirmed stopped, the result is an administrative error reported to you. The lock stays in place. It fails closed.
- **End of file is not proof.** A stream closing does not establish that the remote work stopped. The acknowledgement is explicit, and the forwarded application, SSH and Kubernetes paths each carry bounded source freshness alongside it.

Certificates carry signed **account epochs**, including ancestor accounts for derived credentials. Revoking an account therefore reaches credentials derived from it without waiting for expiry, so locking a bot reaches the application credentials it minted.

The account change and subject epoch are published atomically, so browser sessions and existing certificates cannot regain authority by reactivating the username.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A test identity with a **live** connection passing traffic. Testing a lock against an idle identity proves only half of it.
- A second operator, ideally, to apply the lock while you hold the session.
- The audit path working, since administrative success requires accepted audit evidence.

## Step 1 Establish a live session

Have the test identity open an authorized connection and keep traffic flowing. The point is to observe the connection stop, which needs it to be running.

## Step 2 Apply the lock

```sh
pathwardctl lock create --user alice --reason "offboarding ticket 1234"
```

The reason is recorded. Use a ticket or incident reference rather than a free-text note; this is the field a future reader has to reconstruct the decision from.

## Step 3 Read the result carefully

Success means the lock committed, audit evidence was accepted, and every covered serving stream acknowledged stopping.

An error means one of those did not complete. It does **not** mean the lock was rolled back. Keep the original operation identity when recovering an uncertain result rather than issuing a fresh request.

## Step 4 Remove the lock when appropriate

```sh
pathwardctl lock delete --user alice
```

After reactivation, the identity must reissue credentials and authenticate again. Old credentials do not resume, because the subject epoch moved.

## Verify

Both halves are required. Either alone can pass for the wrong reason.

### Allowed

Before locking, confirm the identity genuinely has access: its live connection carries traffic, and a fresh request succeeds. Without this baseline a later denial proves nothing, because an identity with no applicable role is denied anyway.

```sh
pathwardctl audit --limit 20
```

The allow appears in the audit log for that identity.

### Denied

After locking, require **both**:

1. The **existing connection stops.**
2. A **new request with the still-unexpired credential fails.**

Checking only the first can pass while the credential still opens new connections. Checking only the second can pass because the credential simply expired on its own.

Also confirm the derived case: a credential **derived** from the locked account is refused too, without waiting for its own expiry. And confirm that reactivating the username does not restore the old browser session or certificate.

Record subject, target, time, denial and audit reference. Never record tokens or credential material.

## Roll back

```sh
pathwardctl lock delete --user alice
```

Removing a lock restores the ability to obtain new credentials. It does not resurrect the cancelled sessions, and the identity must authenticate again.

If a lock was applied in error during an incident, removing it is the correct action, but treat the cancelled sessions as genuinely ended rather than expecting them to resume.

## Troubleshooting

**`lock create` returned an administrative error.** A covered connection could not be confirmed stopped, or audit evidence was not accepted. **The lock is still in place.** Investigate the connection; do not reapply the lock expecting a different outcome.

**The connection stopped but a new request succeeded.** The credential is still being accepted somewhere. Confirm the lock covers the right subject, and check whether the request path carries the account epoch.

**A derived credential still works.** Legacy certificates and join records **without account-epoch authority are not eligible** for admission or recovery. Upgrade all issuers and consumers before reopening ingress; an old credential without epoch authority is the gap.

**Access returned after reactivation.** Expected only for newly issued credentials. If an old session resumed, the subject epoch did not move; treat that as a serious finding rather than convenience.

**Deleting the user did not revoke anything extra.** Directory deactivation, directory deletion and console local-user deletion use the **same** revocation lifecycle as a lock. They are not stronger.

**A stream closed but you cannot confirm the work stopped.** That is the distinction the acknowledgement exists for. Do not treat the closed socket as proof.

## Next steps

- [Session lifetime](session-ttl.md) — bounding how long a credential lives absent a lock.
- [Audit events](../audit-and-recording/audit-events.md) — the records a lock produces.
- [Sessions and revocation](../../core-concepts/sessions-and-revocation.md) — the concept behind this page.

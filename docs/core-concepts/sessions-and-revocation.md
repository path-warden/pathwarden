<!-- doc: concept -->
# Sessions and revocation

Short-lived credentials limit how long a compromise lasts. Revocation is what ends access before that. The two are different mechanisms, and confusing them is how access appears to be withdrawn while it is still working.

## What a session is

For native clients there is no session object. There is a short-lived certificate, and it is valid until it expires. Its lifetime is capped by the minimum `session_ttl` across the caller's roles and the global cap.

For browsers a session is two things at once: an ES256 token held by the client, **and** a server-side record. The pairing is deliberate. A self-contained token cannot be withdrawn, so the server-side record is what makes revocation and locks take effect on the next request.

## Expiry is not revocation

A certificate stays valid for its full lifetime. Removing a role, withdrawing an assignment, disabling a connector or rolling back a release changes what will be issued **next**. None of them invalidates a credential already in someone's hands.

This is the single most commonly mistaken point in the system. Deleting a credential file on a machine you control is not revocation either; it removes one copy.

To end access now rather than at expiry, apply a lock.

## Locks and physical-stop proof

Creating a lock commits the restrictive lock and the browser revocation marker **first**, then waits for audit acceptance and, for each covered live connection, proof that the work actually stopped.

A shared session guard owns the pieces that make that possible: source expiry, monitoring of the authority, cancellation, and joined cleanup. The forwarded application, SSH and Kubernetes paths each carry bounded source freshness and explicit stopped acknowledgements.

Two properties matter:

- **Missing proof does not undo the lock.** If a covered connection cannot be confirmed stopped, the result is an administrative error reported to the operator. The lock stays in place. Failing closed is the point.
- **End of file is not proof.** A stream closing does not establish that the remote work stopped. The acknowledgement is explicit.

So a lock answers "is this identity still working right now", not merely "will it be refused next time".

## Verifying revocation

Because expiry and revocation are different, a revocation test has two halves and both are required:

1. An existing live stream stops.
2. A **new** request made with the still-unexpired credential is denied.

Checking only the first can pass while the credential remains usable for new connections. Checking only the second can pass simply because the credential expired on its own. Together they establish that the lock did the work.

## Multi-factor within a session

A role requiring multi-factor is satisfied by a marker bound to the certificate, placed there by a fresh, single-use WebAuthn step-up at issuance. A certificate issued before the step-up does not gain the marker, and the second factor is assertion-only with strict replay protection on the signature counter.

The effect is that "this session was multi-factor verified" is a property of the credential rather than a flag someone could set elsewhere.

## Where to go next

- [Locks](../zero-trust-access/access-controls/index.md) covers applying locks operationally.
- [Roles and labels](roles-and-labels.md) covers `session_ttl` and `require_mfa`.
- [Certificates and trust](certificates-and-trust.md) covers what the credential carries.
- [Review audit](../get-started/5-review-audit.md) covers reading the recorded decisions.

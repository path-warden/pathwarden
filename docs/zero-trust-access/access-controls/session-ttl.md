<!-- doc: guide capability -->
# Session lifetime

> **Status:** Available · [Evidence](../../../crates/session/)

Cap how long an issued certificate lives, per role.

## How it works

Each role may set `session_ttl`, in seconds. The lifetime applied to an issued certificate is the **minimum** across every role the caller holds, falling back to the global cap when no role narrows it.

That rule has one consequence worth internalizing: **adding a role can only shorten a session, never extend one**. A sensitive role can tighten lifetimes without anyone changing global policy, and nobody can lengthen their own session by acquiring another role.

A value of `0` is invalid. Set a real number or leave the field out and inherit the global cap.

Lifetime is not revocation. A short lifetime limits how long a compromise lasts; it does not end access on demand. For that, see [Locks](locks.md).

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A test identity holding a known set of roles, so you can predict the minimum.
- Knowledge of the global cap in effect.

## Step 1 Decide the lifetime for the role

Choose a value against what the role grants, not against convenience. A role reaching production data is the one that should shorten sessions; a read-only role rarely needs to.

Remember the holder may also hold other roles, so the value you set is a ceiling on their session, not necessarily the lifetime they get.

## Step 2 Set `session_ttl` in the role document

Add it to the role document and create the role with `--file`, since the shorthand does not carry a session policy:

```sh
pathwardctl role create --file role.json
```

## Step 3 Work out the expected effective cap

List the roles the identity holds and take the smallest `session_ttl` among them, bounded by the global cap:

```sh
pathwardctl role ls
```

Do this before testing. Predicting the value first is what turns the next step into a check rather than an observation.

## Verify

### Allowed

Issue a fresh credential for the test identity and confirm the certificate's validity window matches the minimum you predicted, not the value on any single role.

Inspect the issued certificate's expiry directly rather than trusting a UI summary:

```sh
pathwardctl audit --kind cert.issued --limit 10
```

The issuance event for that identity should reflect the expected lifetime.

### Denied

Add a second role with a **shorter** `session_ttl` to the same identity, reissue, and confirm the new certificate is shorter. Then confirm the reverse does not work: adding a role with a **longer** `session_ttl` does not lengthen the session.

Finally, confirm an expired certificate is refused. Wait out a short lifetime and attempt a protected operation with the old credential; it must fail rather than being renewed silently.

## Roll back

Edit the role document and recreate the role, or remove it:

```sh
pathwardctl role rm short-lived-operator
```

Changing `session_ttl` affects certificates issued **after** the change. Certificates already issued keep their original validity window, so lengthening a lifetime does not extend credentials in flight, and shortening it does not retroactively cut them. Apply a lock if the point is to end access now.

## Troubleshooting

**Sessions are shorter than the role says.** Another role the identity holds has a smaller value, or the global cap is lower. The effective cap is the minimum.

**Lengthening the value changed nothing.** Either another role is still lower, or the global cap is. The minimum rule means the largest value never wins.

**The role was rejected on creation.** `session_ttl: 0` is invalid, and a session policy requires the `--file` form rather than the allow-only shorthand.

**A credential outlived the change.** Validity is fixed at issuance. Reissue, or lock the identity to end it now.

**Clients re-authenticate more often than expected.** That is the lifetime working. If it is disruptive, raise the value on the role that is lowest, not on the role you happen to be looking at.

## Next steps

- [Roles](rbac.md) — the rest of the role model.
- [Locks](locks.md) — ending access immediately rather than at expiry.
- [Sessions and revocation](../../core-concepts/sessions-and-revocation.md) — why the two differ.

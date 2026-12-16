<!-- doc: guide capability -->
# Multi-factor and WebAuthn

> **Status:** Available · [Evidence](../../../crates/webauthn/)

Require a fresh second factor before a role grants access, with the verified factor bound into the certificate.

## How it works

A role may set `require_mfa`. Reaching a resource that role protects then requires a certificate carrying a **fresh MFA claim**.

The flow is: the client performs a WebAuthn step-up, then requests issuance through the MFA-gated path, which stamps an MFA-verified claim into the short-lived certificate. Ordinary issuance does not stamp it, and without the claim access to a `require_mfa` resource is denied.

The important property is where the factor lives. It is **in the certificate**, not in a session cookie or a server-side flag. Two things follow:

- A certificate issued **before** the step-up does not acquire the claim retroactively. Re-authenticating is what satisfies the requirement.
- "This session was multi-factor verified" is a signed statement a verifier reads from the credential, not something any party can assert in a request.

WebAuthn here is an **assertion-only** second factor with strict replay protection on the signature counter. It is a second factor, not a password replacement: it proves possession of the registered authenticator on top of the primary authentication.

## Prerequisites

- An administrator credential with the four `PATHWARDCTL_*` values set.
- A test identity with a registered WebAuthn authenticator.
- A browser and platform that support WebAuthn.
- A resource to protect, and a second identity without the step-up, for the denial.

## Step 1 Register an authenticator

Have the test identity register its authenticator through the console before anything depends on it. An identity with no registered authenticator cannot complete a step-up, and a role requiring one will deny it permanently.

## Step 2 Set `require_mfa` on the role

Add it to the role document and create the role with `--file`:

```sh
pathwardctl role create --file role.json
```

Scope it deliberately. `require_mfa` on a broad role means every resource it reaches demands a step-up.

## Step 3 Perform the step-up and reissue

As the test identity, authenticate, complete the WebAuthn step-up, and obtain a certificate through the MFA-gated issuance path. The result carries the MFA-verified claim.

An ordinary login after this does **not** carry the claim. The step-up is per issuance, which is what makes it per-session.

## Step 4 Confirm the claim reached the certificate

```sh
pathwardctl audit --kind cert.issued --limit 10
```

Check the issuance event for the identity. A certificate issued through the ordinary path and one issued through the gated path are distinguishable, and only the latter satisfies the role.

## Verify

### Allowed

With a certificate carrying a fresh MFA claim, reach the protected resource. It succeeds.

Confirm the response is real access — a marker from the upstream — rather than an issued credential:

```sh
pathwardctl role ls
```

For an administrative resource, a successful protected operation is the equivalent evidence.

### Denied

Three denials matter, and all three should be checked:

1. The **same identity with an ordinary certificate**, issued without the step-up, is refused the protected resource. This is the core check.
2. An identity with **no registered authenticator** cannot complete a step-up and is refused.
3. A **replayed assertion** is refused. The signature counter is checked strictly, so re-presenting a captured assertion fails.

The first is the one people skip, and it is the one that proves the requirement is enforced at issuance rather than suggested.

## Roll back

Remove `require_mfa` from the role document and recreate the role, or remove the role:

```sh
pathwardctl role rm infrastructure-operator
```

Certificates already carrying the claim keep it until they expire; removing the requirement does not invalidate them. Removing an identity's registered authenticator prevents future step-ups but does not revoke a certificate already stamped — apply a lock for that.

## Troubleshooting

**The role always denies, even right after signing in.** Ordinary login does not stamp the claim. The step-up and the gated issuance path are what do.

**The step-up succeeds but access is still refused.** The certificate in use is the older one. Confirm the client is presenting the newly issued credential rather than a cached profile.

**An identity can never satisfy the requirement.** It has no registered authenticator. Register one before the role depends on it.

**A previously working authenticator is rejected.** Strict signature-counter checking refuses a counter that did not advance. A cloned or replayed authenticator looks exactly like this, so investigate rather than relaxing the check.

**Access persisted after the requirement was added.** Existing certificates were issued before the change and remain valid until expiry. Lock the identity, or wait out the [session lifetime](session-ttl.md).

## Next steps

- [Session lifetime](session-ttl.md) — capping how long a stamped certificate lives.
- [Locks](locks.md) — ending access immediately.
- [Certificates and trust](../../core-concepts/certificates-and-trust.md) — how the claim travels in the certificate.

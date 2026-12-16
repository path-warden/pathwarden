<!-- doc: guide capability -->
# Signer rotation and restore

> **Status:** Available · [Evidence](../../crates/ca/)

Rotate a workload signing key with an overlap, or distrust one immediately after a compromise.

## How it works

Rotation is a sequence with an acknowledgement gate in the middle, and the gate is the point: you do not switch to a new key until every managed observer has confirmed it holds the new public material.

The sequence is **register → publish → distribute and confirm → switch → retire**.

A registration binds a real enrolled bot **instance ID**, not a pod name. Each purpose — `x509` or `jwt` — rotates independently.

The critical gap is external verifiers. Managed clients acknowledge; **external verifiers are not covered by managed acknowledgements**. You distribute the overlap bundle to them and confirm refresh yourself, and if you skip that, switching breaks them.

For a compromise there is a separate path. Distrust replaces ordinary overlap: it removes the compromised key rather than retiring it gracefully, which is right when the old key must stop being trusted immediately and wrong as a routine rotation.

Managed signer controls require a direct, **unscoped local administrator** certificate with certificate-authority privileges. The delegated issuer cannot operate them, which stops a compromised issuer from rotating its own keys.

## Prerequisites

- A direct, unscoped local administrator certificate with certificate-authority privileges.
- The real enrolled **instance ID** of each managed observer, and its exact enrolment binding.
- A list of every external verifier, and a way to confirm each has refreshed.
- An idempotency key for each administrative request.
- Knowledge of the longest credential lifetime in flight, since that bounds the overlap.

## Step 1 Register each managed observer

Register every managed observer against its exact enrolment binding and instance ID, for the purpose being rotated. A registration against a pod name rather than an instance ID is not valid.

## Step 2 Publish the new key

Publish for that purpose and rotation, then poll the status until it reports the new key is published.

Publishing makes the new public key available. It does not start signing with it.

## Step 3 Distribute the overlap bundle and confirm refresh

```sh
pathwardctl workload bundle --domain workloads.example.test
```

Distribute to every external verifier and **confirm each has refreshed**. This is the step the mechanism cannot do for you, and skipping it is how a rotation breaks production.

## Step 4 Switch, once everything has acknowledged

With all managed instances acknowledged **and** external verifiers confirmed, submit the switch with the same purpose and rotation. Signing moves to the new key.

## Step 5 Retire the old key

Retire removes the old public key, and only after its configured retirement delay. Keep bundle distribution running through the **last credential expiry plus verifier clock skew**.

```sh
pathwardctl workload diagnostics expiry --domain workloads.example.test
```

## Verify

### Allowed

After switching, a freshly issued credential verifies at both a managed consumer and an external verifier:

```sh
pathwardctl workload diagnostics freshness
```

During the overlap, confirm a credential issued under the **old** key still verifies. That is the property the overlap exists for, and if it fails you switched before distribution completed.

### Denied

1. **Switching before acknowledgements** is refused. The gate is enforced, not advisory.
2. After **retire**, a credential signed by the retired key no longer verifies.
3. After **distrust**, the compromised key is rejected immediately rather than honoured through an overlap.

Confirm the authority boundary too: the delegated issuer cannot execute these controls.

## Roll back

A rotation that has not switched can be abandoned; the published key is simply never selected, and signing continues under the current one.

After a switch, going back is another rotation rather than an undo. The old key is still published until retirement, so re-switching is possible within that window — after retirement it is not, and recovery means a restore.

Draining stops new signing while keeping public trust readable, which is the safe holding state when you are unsure.

## Compromise: distrust rather than overlap

For a compromised key, submit distrust for that purpose instead of an ordinary overlap. Then:

1. Push the replacement bundle.
2. **Remove the compromised key at every external verifier.**
3. **Terminate affected application sessions.**
4. Publish and switch a fresh key.

The second and third steps are the ones that actually end the exposure. Distrust at the cluster stops new signing, but a verifier still holding the compromised key will keep accepting credentials signed by it, and an established TLS session is not torn down by key distrust.

## Issuer readiness and restore

Workload issuer readiness is reported separately from TCP readiness. It reports the public bundle revision, the backend cursor, the earliest active signer expiry and the freshness deadline.

A **planned overlap is ready**. A **drained or emergency-fenced issuer is not**.

Managed clients close streams on observed authority loss and require a fresh snapshot. An undetected partition has a **30-second lease**, so a client can continue briefly against authority it can no longer see — bounded, but not zero.

None of this erases credentials or terminates TLS connections a consumer already established. Readiness is about issuance, not about reaching into existing sessions.

## Troubleshooting

**Switch is refused.** Not every managed instance has acknowledged. Poll status and find the one that has not.

**External verifiers broke at the switch.** They were never confirmed. They are not covered by managed acknowledgements; distribute the overlap bundle and confirm refresh before switching.

**A registration is rejected.** It must bind a real enrolled instance ID and the exact binding. A pod name is not an instance ID.

**Rotating one purpose did not affect the other.** Correct. `x509` and `jwt` rotate independently.

**Controls are refused with an authorization error.** They need a direct, unscoped local administrator certificate with certificate-authority privileges. The delegated issuer cannot operate them.

**Credentials kept working after distrust.** Check the verifiers still hold the compromised key, and whether the sessions in question were established before the distrust. Both need explicit action.

**The issuer is ready but will not sign.** A drained issuer keeps public trust readable while signing nothing. That is the drained state, not a fault.

## Next steps

- [Native workload issuer](native-workload-issuer.md) — the issuer and its trust domain.
- [X.509 and JWT credentials](x509-and-jwt-credentials.md) — what verifiers check.
- [Certificate authority rotation](../installation/operations/ca-rotation.md) — the cluster authorities, which rotate separately.

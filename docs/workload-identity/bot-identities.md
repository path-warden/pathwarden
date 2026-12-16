<!-- doc: guide capability -->
# Bot identities

> **Status:** Available · [Evidence](../../crates/identity/)

Enrol a machine identity, bound to its enrolment path, with per-instance theft detection.

## How it works

A bot is a machine identity whose certificate carries only the `bot` role. On its own it reaches nothing. The roles it may **assume** are recorded server-side when it is provisioned, and the subset check runs against that record rather than against the request, so a workload cannot widen its own access.

A bot is provisioned against a **binding**, which ties it to its enrolment path. Administrative operations that act on a running instance — revoke, re-enrol — take the binding **and a real enrolled instance ID**. A pod name is not an instance ID, and that distinction matters because pods are recreated while instances are what actually hold credentials.

Each join stamps a per-instance marker into the certificate, alongside a renewal generation counter. That is the theft-lock: if the same identity is observed operating from two instances, the condition is detectable rather than invisible, and a cloned credential diverges from the legitimate one as soon as either renews.

Machine credentials are copied far more often than they are stolen outright, which is what makes per-instance marking worth the complexity.

## Prerequisites

- A cluster with the native issuer enabled.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- The binding the bot will enrol through, and the roles it should be permitted to assume.
- A private, durable credential directory per instance.

Never share one credential directory between instances. Doing so defeats the per-instance marker that makes a copied credential detectable, which is the main thing this mechanism provides.

## Step 1 Provision the bot

```sh
pathwardctl workload bot provision --name payments-api --binding payments --role app
```

`--role` is repeatable and records what the bot may assume. Grant the narrowest set that works; widening later is an operator action, which is the point.

## Step 2 Give each instance its own directory

Run each instance as its own service account with a private, durable credential directory at mode `0700`, the authenticated authority file, and the join token injected from its secret store. Never put a token in YAML.

## Step 3 Inspect what was recorded

```sh
pathwardctl workload bot inspect --name payments-api
```

Check the recorded roles and binding match what you intended. This record, not the workload's configuration, is what bounds the bot.

## Step 4 Confirm renewal happens

Watch a credential renew rather than assuming it will. The generation counter advances on renewal, and a credential that never renews is one you will discover at expiry rather than before it.

## Verify

### Allowed

The bot obtains a credential for an application its recorded roles permit, and reaches the upstream:

```sh
pathwardctl workload diagnostics audit --correlation payments-api-001
```

The claim event appears for that correlation. Confirm the upstream returned its marker, not merely that a credential was issued.

### Denied

Three denials, each testing a different bound:

1. Requesting a role **not in the bot record** fails. The subset check is server-side.
2. Requesting an **unauthorized application** yields no usable credential.
3. A credential presented with the **wrong authority** is refused.

Then test theft-lock: lock the bot and confirm a credential from the locked instance stops working.

```sh
pathwardctl workload bot lock --name payments-api --reason "suspected credential copy"
```

## Roll back

Lock first, which stops new issuance immediately:

```sh
pathwardctl workload bot lock --name payments-api --reason "rollback"
```

To remove a specific compromised instance rather than the whole identity, revoke it by instance:

```sh
pathwardctl workload bot revoke --name payments-api --binding payments --instance-id 01HV0000000000000000000000
```

Bring a clean instance back with a re-enrolment, which needs the same three values:

```sh
pathwardctl workload bot reenroll --name payments-api --binding payments --instance-id 01HV0000000000000000000001
```

Locking stops issuance. It does not retract credentials already delivered to offline verifiers; those expire on their own short schedule.

## Troubleshooting

**Revoke or re-enrol is refused.** Both need the binding **and a real enrolled instance ID**. A pod name will not work.

**The bot cannot assume a role its configuration lists.** The configuration states what it will request; the server-side record states what it may have. Update the record.

**Two instances appear to share an identity.** That is the theft-lock condition surfacing. Investigate before clearing it; a shared credential directory is the usual innocent cause and is itself a misconfiguration.

**Renewal stopped and nobody noticed.** Supervisors retry only transient failures. Revocation, a lock, a generation mismatch, an authorization denial, a malformed success response and an identity mismatch are all terminal. See [Logout and recovery](../zero-trust-access/sso/logout-and-recovery.md).

**A locked bot still reaches an upstream.** Check whether the verifier is offline and holding an unexpired credential. Locking is immediate for issuance, not for credentials already in flight.

**Credentials appear in the wrong directory.** Each application gets its own output directory beneath the destination directory. Confirm the layout rather than assuming one shared path.

## Next steps

- [Kubernetes ServiceAccount join](kubernetes-serviceaccount-join.md) — enrolling without a shared secret.
- [CI/CD](ci-cd.md) — bots in pipelines.
- [Identities](../core-concepts/identities.md) — the three-hop machine chain.

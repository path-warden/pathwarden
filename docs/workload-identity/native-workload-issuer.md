<!-- doc: guide capability -->
# Native workload issuer

> **Status:** Available · [Evidence](../../test/native-workload-issuer/evidence.md)

The in-cluster issuer that mints workload credentials for a trust domain.

## How it works

On a fresh cluster Auth **enables the native issuer by default** and requires a workload trust domain. Set the same canonical domain on every replica.

> [!IMPORTANT]
> A restart or reinstall on retained storage is **not a new cluster** and cannot repin the trust domain. The domain is chosen once, on a genuinely fresh cluster, and changing your mind later means a new cluster.

To install without an issuer, disable it in the same configuration section; no domain is then needed.

The identity registry is a set of definitions, managed over the authenticated Auth transport. Each definition carries an **opaque revision**: replacement and deletion require it, and on a conflict you fetch again and review the current definition rather than retrying a stale edit. The resource name and SPIFFE ID cannot be changed in place.

Creating a definition does **not** create a signer, issue a credential or provision a socket. Those are separate, which is why a registry full of definitions can coexist with nothing being issued.

The connector's TCP forwarding path does **not** use this registry at all. If you are forwarding a TCP application, this issuer is not involved.

Issuer readiness is reported **separately from TCP readiness**, and that separation is deliberate: a cluster can serve application traffic while the workload issuer is drained.

## Prerequisites

- A genuinely fresh cluster, if you intend to set the trust domain.
- A canonical trust domain you control, identical on every replica. It is independent of the cluster's public address.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- For the managed signer controls, a direct, **unscoped local administrator** certificate with certificate-authority privileges. The delegated issuer cannot operate them.

## Step 1 Set the trust domain on every replica

Configure the workload trust domain in the Auth service section. Every replica must carry the same canonical value; a mismatch is not reconciled for you.

## Step 2 Confirm the issuer came up

```sh
pathwardctl workload diagnostics signer --domain workloads.example.test
```

A planned overlap is ready. A **drained** or **emergency-fenced** issuer is not, and will not sign.

## Step 3 Register identity definitions

```sh
pathwardctl workload preflight --file identity.yaml
pathwardctl workload identity apply --file identity.yaml
```

Record the opaque revision from each apply. You will need it to replace or delete the definition.

## Step 4 Inspect and list what exists

```sh
pathwardctl workload identity inspect --name payments-api
```

```sh
pathwardctl workload identity ls
```

## Step 5 Activate the issuer when migrating

On a cluster migrating to the native issuer, activation is an explicit server step rather than a configuration reload. It records activation for the configured trust domain in the durable backend and then exits **without starting services**, so Auth is restarted afterwards to serve the domain.

Activation is refused in development mode, alongside the Pathways inspection flag, and during an explicit restore. Those refusals are deliberate: each represents a state where recording an activation would be misleading.

## Verify

### Allowed

The issuer reports a ready signer and an expiry you expect:

```sh
pathwardctl workload diagnostics expiry --domain workloads.example.test
```

Then confirm an actual credential is issued and verifies at a peer, which is the only end-to-end evidence. [Get started](getting-started.md) walks through it.

### Denied

1. A definition applied with a **stale revision** is refused rather than overwriting a concurrent change.
2. An attempt to change a definition's **name or SPIFFE ID in place** is refused.
3. A **drained** issuer signs nothing, while its public trust stays readable.
4. The **delegated issuer** cannot operate the managed signer controls; only a direct unscoped administrator with certificate-authority privileges can.

The fourth matters because it is the separation that stops a compromised issuer from rotating its own keys.

## Roll back

Delete a definition with its revision:

```sh
pathwardctl workload identity rm --name payments-api --revision 3
```

To stop signing without losing public trust, drain the issuer. Draining stops new signing while keeping the public bundle readable, which is what lets verifiers keep validating credentials already in flight.

Keep bundle distribution running through the **last credential expiry plus verifier clock skew**. Stopping distribution early strands verifiers holding valid credentials.

Disabling enrolment does not revoke credentials already delivered to offline verifiers.

## Troubleshooting

**The trust domain cannot be changed.** Correct. A restart or reinstall on retained storage is not a new cluster. Changing it requires a new cluster.

**Replicas disagree about the domain.** Set the same canonical value on every replica. It is not reconciled automatically.

**Definitions exist but nothing is issued.** A definition creates no signer, credential or socket. Check the signer, then provision a bot.

**A conflict on replace.** Fetch the current definition and review it. Do not retry with the old revision.

**Readiness looks fine but signing fails.** Issuer readiness is separate from TCP readiness. Check the issuer specifically; a drained or fenced issuer is not ready even when the cluster serves traffic.

**Managed signer controls are refused.** They need a direct, unscoped local administrator certificate with certificate-authority privileges. The delegated issuer cannot operate them.

**Activation exits without starting the server.** That is what it does. Restart Auth afterwards to serve the domain.

## Next steps

- [Signer rotation and restore](signer-rotation-and-restore.md) — rotating keys and recovering the issuer.
- [X.509 and JWT credentials](x509-and-jwt-credentials.md) — the credentials it mints.
- [Workload API sidecar](workload-api-sidecar.md) — delivering them to an application.

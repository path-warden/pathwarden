<!-- doc: guide capability -->
# Get started with workload identity

> **Status:** Available · [Evidence](../../test/native-workload-issuer/evidence.md)

Give one Kubernetes workload an identity, deliver it a credential, and prove it with an allowed and a denied mTLS request.

## How it works

A workload identity is a definition registered in the cluster, a bot enrolled against a binding, and a credential issued to a verified recipient. The three are separate, and registering one does not create the next.

Creating a definition does **not** create a signer, issue a credential or provision a socket. It records that an identity may exist and what may receive it.

Issuance has a deliberate shape: an enrolled parent can renew or delegate but **cannot issue a credential directly**. Issuance goes through a non-renewable issuer child, so the thing that can mint credentials cannot also renew itself into a longer-lived position.

Credentials are short by design. The JWT ceiling is **five minutes** and X.509 is **fifteen**, and both can expire earlier with the proof, grant, definition or signer that backed them.

Verification is where most mistakes happen. You export the public bundle for the trust domain and bind it, in your verifier's trusted configuration, to the **expected** local domain. Do not add these authorities to the cluster TLS or application JWT trust stores; they are a separate trust root for a separate purpose.

## Prerequisites

- A cluster with the native issuer enabled and `workload_trust_domain` set to the same canonical domain on **every** replica.
- An administrator credential with the four `PATHWARDCTL_*` values set.
- A Kubernetes workload with a projected ServiceAccount token, and its namespace and service account on the cluster's allowlist.
- A peer you control that can perform mTLS, to act as the verifier.
- A second workload, or a second identity, that should **not** be authorized, for the denial.

A restart or reinstall on retained storage is not a new cluster and **cannot repin the trust domain**. Choose it deliberately the first time.

## Step 1 Validate the definition before applying it

```sh
pathwardctl workload preflight --file identity.yaml
```

Preflight checks the definition without creating anything. Fix findings here rather than after the identity exists, because the resource name and SPIFFE ID **cannot be changed in place**.

## Step 2 Apply the definition

```sh
pathwardctl workload identity apply --file identity.yaml
pathwardctl workload identity ls
```

Save the opaque revision Auth returns. Replacement and deletion require it, and on a conflict you fetch again and review the current definition rather than retrying a stale edit.

## Step 3 Provision a bot against its binding

```sh
pathwardctl workload bot provision --name payments-api --binding payments --role app
```

The binding ties the bot to its enrolment path. The roles it may assume are recorded server-side at this point, so the workload cannot widen them later.

## Step 4 Export the public bundle to the verifier

```sh
pathwardctl workload bundle --domain workloads.example.test
```

Bind the returned bundle to the **expected** local domain in the verifier's trusted configuration. Binding it to whatever domain the bundle claims defeats the check, because the domain is the thing being asserted.

Keep this separate from the cluster TLS and application JWT trust stores.

## Step 5 Confirm the issuer is ready

```sh
pathwardctl workload diagnostics signer --domain workloads.example.test
pathwardctl workload diagnostics expiry --domain workloads.example.test
```

Workload issuer readiness is reported **separately from TCP readiness**. A planned overlap is ready; a drained or emergency-fenced issuer is not.

## Verify

Both requests must reach the same verifier with the same bundle, so only the identity differs.

### Allowed

From the authorized workload, open an mTLS connection to the verifier. The verifier must check the chain, the time **and the expected peer SPIFFE ID** against the `x509-svid` authority.

```sh
pathwardctl workload diagnostics freshness
```

The connection succeeds and the peer presents the expected SPIFFE ID. Checking only that the chain validates is insufficient: a chain-valid credential for a *different* identity would also pass, which is exactly the case the next check covers.

For a JWT credential, select the `jwt-svid` key by `kid`, pin ES256, and check the subject, time and **receiver audience**.

### Denied

From the second, unauthorized workload, attempt the same mTLS connection. It is refused.

Then confirm two narrower denials:

- An **unmounted or foreign** ServiceAccount token does not yield a credential.
- A credential presented to a verifier expecting a **different** SPIFFE ID is rejected even though its chain validates.

The second is the one that proves peer-identity checking rather than mere chain validation.

## Roll back

Lock the bot to stop new issuance immediately:

```sh
pathwardctl workload bot lock --name payments-api --reason "rollback"
```

Then remove the definition, supplying the revision:

```sh
pathwardctl workload identity rm --name payments-api --revision 3
```

**Disabling enrolment does not revoke credentials already delivered to offline verifiers.** They remain valid until they expire, which is minutes rather than hours, but it is not instantaneous. Plan the rollback around that window rather than assuming removal is immediate.

## Troubleshooting

**Applying the definition is refused with a conflict.** Another change landed. Fetch the current definition and review it; do not retry a stale edit with the old revision.

**The name or SPIFFE ID needs changing.** Neither can change in place. Create a new definition and retire the old one.

**No credential is issued despite a valid definition.** A definition creates no signer, credential or socket. Provision the bot and confirm the signer with `diagnostics signer`.

**Issuance fails from the parent identity.** An enrolled parent can renew or delegate but cannot issue directly. Issue through the non-renewable issuer child.

**A selector matches but nothing is returned.** Selectors return at most **16** authorized identities, all or none. Narrow the selector.

**A retry produced a different result.** An exact retry while authorization is live returns the original result. Do not reuse an operation ID after changing the request or refreshing the proof — that is a new operation.

**mTLS validates but the wrong workload is accepted.** The verifier is checking the chain and not the expected peer SPIFFE ID. Both are required.

**The connector's TCP path ignores the identity.** It does not use this registry. See [Connector configuration](../installation/configuration/connector.md).

## Next steps

- [Bot identities](bot-identities.md) — enrolment, theft-lock and re-enrolment.
- [X.509 and JWT credentials](x509-and-jwt-credentials.md) — the two credential profiles and their verification rules.
- [Kubernetes ServiceAccount join](kubernetes-serviceaccount-join.md) — what the join does and does not attest.

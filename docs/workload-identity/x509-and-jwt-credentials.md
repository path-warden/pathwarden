<!-- doc: guide capability -->
# X.509 and JWT credentials

> **Status:** Available · [Evidence](../../test/native-workload-issuer/evidence.md)

Request either credential profile, and verify it correctly at the receiving end.

## How it works

Issuance takes a `query` naming the identity and a `profile` choosing the credential type:

| Profile | Shape | Ceiling |
|---|---|---|
| X.509 | `{"x509":{"csr_pem":"<ML-DSA-87 CSR PEM>"}}` | 15 minutes |
| JWT | `{"jwt":{"audiences":["ledger"]}}`, sorted and unique | 5 minutes |

Both can expire **earlier** than the ceiling if the proof, grant, definition or signer backing them expires first. The ceiling is a maximum, not a promise.

The query is either `{"name":"payments-api"}` or `{"labels":{"team":"payments"}}`. A label selector returns **at most 16** authorized identities, all or none — there is no partial result to misread.

**The CSR private key stays at the recipient.** Nothing sends it anywhere, which is the property that makes an X.509 SVID meaningful: the holder proves possession rather than being handed a key someone else also saw.

Every request carries a unique operation ID, an absolute expiry, a fresh issuance assertion, and the trusted agent's **kernel-observed non-root peer UID**. That last one is why a socket-delivered credential cannot be claimed by an arbitrary process on the host.

An exact retry while authorization is still live returns the original result. Changing the request or refreshing the proof makes it a **new** operation, so reusing the operation ID is wrong rather than merely redundant.

## Prerequisites

- A workload identity and an enrolled bot, from [Get started](getting-started.md).
- The public bundle for the trust domain, bound in the verifier's trusted configuration to the **expected** local domain.
- For X.509, an ML-DSA-87 key pair at the recipient and a CSR generated from it.
- For JWT, the exact audience the receiver will check.

Do not add the workload authorities to the cluster TLS or application JWT trust stores. They are a separate trust root.

## Step 1 Choose the profile

Choose X.509 when the consumer does mTLS and you want peer identity at the transport layer. Choose JWT when the consumer validates a bearer assertion with an audience.

The fifteen-versus-five-minute difference matters for a consumer that cannot refresh quickly. Neither is long enough to treat as configuration you set and forget.

## Step 2 Generate the CSR at the recipient, for X.509

Generate the key and CSR where the credential will be used. The private key never leaves that host, and the issuer only ever sees the CSR.

## Step 3 Request the credential

Supply the operation ID, absolute expiry, fresh assertion, peer UID, query and profile. Sort and deduplicate JWT audiences; the field expects them that way.

## Step 4 Export the bundle for the verifier

```sh
pathwardctl workload bundle --domain workloads.example.test
```

Bind it to the expected local domain. Then confirm the signer and expiry the verifier will be working against:

```sh
pathwardctl workload diagnostics expiry --domain workloads.example.test
```

## Verify

The verification rules differ by profile, and both have a step people omit.

### Allowed

**For mTLS**, verify three things against the `x509-svid` authority: the chain, the time, **and the expected peer SPIFFE ID**. The connection succeeds and the peer is the identity you expected.

**For a JWT**, select the `jwt-svid` key by `kid`, pin **ES256**, and check the subject, the time **and the receiver audience**. The assertion validates and names the expected subject.

```sh
pathwardctl workload diagnostics freshness
```

### Denied

For each profile, the omitted check is the test:

1. A **chain-valid credential for a different identity** is rejected. If it is accepted, the verifier is checking the chain and not the peer SPIFFE ID.
2. A JWT with a **different audience** is rejected. If it is accepted, the receiver is not checking the audience, and any holder of any SVID in the domain can call it.
3. A JWT signed with an **unexpected algorithm** is rejected, because ES256 is pinned rather than read from the header.
4. An **expired** credential is rejected rather than renewed implicitly.

## Troubleshooting

**A credential expires sooner than the ceiling.** Expected. The proof, grant, definition or signer backing it expired first. Check `diagnostics expiry`.

**The selector returns nothing though identities match.** Selectors cap at 16 and return all or none. Narrow it.

**A retry returned a different result.** The request or proof changed, making it a new operation. Do not reuse an operation ID across a changed request.

**Issuance is refused with a peer UID error.** The kernel-observed peer UID must be non-root and must be the trusted agent's. A root-owned claimer is refused by design.

**mTLS accepts the wrong workload.** The verifier is not checking the expected peer SPIFFE ID.

**A JWT is accepted by the wrong service.** The audience is not being checked at the receiver. The audience is the only thing scoping a JWT to one consumer.

**Verification started failing after a rotation.** The verifier holds the old bundle. External verifiers are **not** covered by managed acknowledgements; distribute the overlap bundle and confirm refresh. See [Signer rotation and restore](signer-rotation-and-restore.md).

## Next steps

- [Workload API sidecar](workload-api-sidecar.md) — delivering these credentials over a private socket.
- [Signer rotation and restore](signer-rotation-and-restore.md) — keeping verifiers current.
- [Native workload issuer](native-workload-issuer.md) — the issuer that mints them.

<!-- doc: reference -->
# Workload identity resources

The identity definition, the issuance request shape, and the bundle a verifier consumes.

## Identity definitions

Managed with `pathwardctl workload identity apply|inspect|ls|rm`, and validated before creation with `pathwardctl workload preflight --file`.

Each definition carries an **opaque revision**. Replacement and deletion require it, and on a conflict you fetch the current definition and review it rather than retrying a stale edit.

The resource name and the SPIFFE ID **cannot be changed in place**. Changing either means a new definition and retiring the old one.

Creating a definition does **not** create a signer, issue a credential or provision a socket. Those are separate, which is why a populated registry can coexist with nothing being issued.

The connector's TCP forwarding path does not use this registry at all.

## Issuance request

| Field | Meaning |
|---|---|
| Operation ID | Unique per intended operation. An exact retry while authorization is live returns the original result |
| Absolute expiry | Bounded by the profile ceiling |
| Issuance assertion | Must be fresh |
| Peer UID | The trusted agent's **kernel-observed non-root** peer UID |
| `query` | `{"name":"payments-api"}` or `{"labels":{"team":"payments"}}` |
| `profile` | The credential type, below |

Changing the request or refreshing the proof makes it a **new** operation, so reusing the operation ID is wrong rather than merely redundant.

A label selector returns **at most 16** authorized identities, all or none. There is no partial result.

## Credential profiles

| Profile | Shape | Ceiling |
|---|---|---|
| X.509 | `{"x509":{"csr_pem":"<ML-DSA-87 CSR PEM>"}}` | 15 minutes |
| JWT | `{"jwt":{"audiences":["ledger"]}}`, sorted and unique | 5 minutes |

Both can expire **earlier** than the ceiling if the proof, grant, definition or signer behind them expires first.

The CSR private key stays at the recipient. Nothing transmits it.

## Bot records

Provisioned with `pathwardctl workload bot provision --name <name> --binding <binding> [--role <role>]`.

The binding ties the bot to its enrolment path. Operations acting on a running instance — `revoke`, `reenroll` — require the binding **and a real enrolled instance ID**. A pod name is not an instance ID.

The roles a bot may assume are recorded server-side at provisioning. The subset check runs against that record, not against the request, so a workload cannot widen its own access.

## Trust bundle

Exported with `pathwardctl workload bundle --domain <domain>`.

Bind the returned bundle, in the verifier's trusted configuration, to the **expected** local trust domain — not to whatever domain the bundle claims. Do not add these authorities to the cluster TLS or application JWT trust stores; they are a separate trust root.

Verification rules:

- **mTLS**: verify the chain, the time **and the expected peer SPIFFE ID** against the `x509-svid` authority.
- **JWT**: select the `jwt-svid` key by `kid`, pin **ES256**, and check the subject, the time **and the receiver audience**.

Omitting the identity or audience check means any credential in the domain is accepted.

## Trust domain

Required when the issuer is enabled, and identical on every replica. It is independent of the cluster's public address.

A restart or reinstall on retained storage is **not a new cluster** and cannot repin the domain.

## Related

- [Get started with workload identity](../../workload-identity/getting-started.md) — the procedure.
- [X.509 and JWT credentials](../../workload-identity/x509-and-jwt-credentials.md) — verification in detail.
- [Native workload issuer](../../workload-identity/native-workload-issuer.md) — the issuer and its trust domain.
- [pathwardctl reference](../cli/pathwardctl.md) — the generated `workload` command reference.

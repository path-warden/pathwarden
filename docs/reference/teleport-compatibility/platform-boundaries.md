<!-- doc: reference -->
# Platform boundaries: machines, governance and controllers

This is the operator boundary for H1/H2/X5. It records contracts present in this
checkout; it does not add chart values or claim production qualification.

## Machines: connector identity is not relay identity or `tbot` output

| Source key/resource | Destination action | Exact boundary |
|---|---|---|
| Teleport `tbot` machine/workload identity or output template | Author a Pathwarden connector config, provision a separately scoped bot token, and give each instance a private durable destination directory. | Different schema and output. Do not mount `.tsh`, Teleport roots, a `tbot` output directory, or a relay token into `connector`. There is no `pathwardctl bot create`; `relay create` is relay/node enrollment. |
| Connector bot identity | `connector` persists and renews `tls-cert.pem`, `tls-key.pem`, `trust-enrollment.json`, and `token-hash` (all written atomically with mode `0600`). A changed token hash explicitly selects a new join. | These are Pathwarden files, not a ServiceAccount identity, SPIFFE SVID, or drop-in `tbot` output. The names are the source contract in `crates/connector/src/lib.rs`, not the older design prose. |
| Connector application output | Configure a real app consumer and a loopback forward; application credentials refresh independently and expiry bounds new and existing streams. | Bot renewal alone is not app qualification. A scoped bot authority, durable private directory, verified native CA, and real consumer are prerequisites. Without them, reject the machine migration as **not qualified**. |

The existing consumer workflow is documented in [`docs/user-guides/log-in.md`](../../user-guides/log-in.md).
Run the connector and consumer in separate terminals/processes; do not put a foreground
connector and a subsequent `curl` in one shell script:

```sh
# terminal A, as the service account
connector --config /etc/pathwarden/connector.yaml --forward web=127.0.0.1:9100

# terminal B, in the isolated consumer environment
curl --fail --noproxy '*' http://127.0.0.1:9100/
```

The narrow source-level lifecycle check is:

```sh
cargo test -p pw-connector startup_action_rejoin_on_token_change
```

It checks the join-versus-renew decision only; it is not proof of a deployed
consumer. The full connector contract is [`crates/connector/DESIGN.md`](../../../crates/connector/DESIGN.md).

## Governance: requests, reviewers and plugins

| Teleport input | Destination action or rejection |
|---|---|
| Generic `access_request` / JIT role elevation | **Reject as unsupported.** `AccessRequest` is an RBAC/import resource name, not a generic request/reviewer/promotion workflow. Required engineering is durable request state, reviewer authorization and self-approval rules, bounded expiry, issuance binding, revocation and audit. |
| Teleport reviewers/access-list owners/notification plugins | **Reject the dependency, not unrelated governance.** There is no generic Teleport plugin callback or access-list CRD in this checkout. Pathwarden does have a distinct, typed AWS assignment workflow with requester/reviewer/consenter and separate reader/writer credentials; do not present that workflow as generic JIT access. |
| Device-posture or downstream-issuance requirements | **No migration claim.** Preserve the source requirement until a named destination implementation and acceptance lane exists; a successful SSO login does not prove either behavior. |

The narrow source checks for the typed AWS workflow are:

```sh
cargo test -p pw-auth aws_assignment
```

This does not qualify a live AWS tenant or a generic access-request feature.

## SSO controller versus Teleport CRDs

The shipped controller is a **namespaced SSO connector controller only**:

- `deploy/sso-controller/crd.yaml` defines only `sso.pathwarden.dev/v1alpha1`,
  kind `SSOConnector`, with `spec.resource` and a status subresource.
- `deploy/sso-controller/README.md` requires one authorized namespace. Secret
  values are `env:NAME` references; the controller's mTLS credential is a
  separate Secret.
- Reconciliation stages an inactive draft; it does not publish. Publication
  requires an operator browser test, exact `candidateRevision`, and `testedBy`.
  `Staged` is not authentication or activation.

The controller contract is source-tested by the isolated acceptance lane, with
its required callback driver and credentials:

```sh
bash deploy/sso-controller/acceptance.sh
```

Run it only against the disposable Kubernetes API described by its README, never
against an ambient or production context. Do not use this CRD as a replacement
for Teleport role, user, provision-token, bot, app, database, Kubernetes,
discovery, or governance CRDs; those require separate supported Pathwarden API
work or are an explicit rejection.

## Federation/trust (X5)

Federation is specified separately in [`docs/zero-trust-access/federation.md`](../../zero-trust-access/federation.md).
The legacy integration chart's `federation.*` fields are not a qualified
standalone-cluster or workload-agent profile. Do not advertise federation from a
healthy tunnel, parsed role map, or successful local login.

## SPIFFE, HSM and hardware custody

- **SPIFFE/SVID:** The [WI11 candidate](../../../test/native-workload-issuer/evidence.md#wi11-release-candidate-qualification) qualified X.509-SVID and JWT-SVID delivery in one trust domain through a Linux Kubernetes pod's private Workload API socket. The [native issuer](../../installation/configuration/server.md#native-workload-issuer-migration) is separate from the TCP connector's mTLS files. It does not provide a node-wide agent, federated trust or drop-in `tbot` outputs.
- **HSM/KMS CA keys:** unsupported. Current CA custody is sealed-at-rest, not
  HSM/KMS-backed. Do not add a PKCS#11 path or infer hardware custody from a
  Secret/PVC. Prerequisites are provider-specific key operations, rotation,
  recovery, failure handling, and target-hardware evidence.
- **Secretless/hardware joins:** reject AWS IAM, TPM, CI/OIDC and similar
  Teleport join methods until each has its own implementation and qualification.

These exclusions are deliberate: no unknown key, plugin, CRD or hardware
dependency may silently become a weaker Pathwarden configuration.

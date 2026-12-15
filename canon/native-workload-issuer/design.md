---
schema_version: 1
id: OKF-WB9D5TGSZZP2
type: design
---

# Native workload identity issuer

## Context

Teleport's useful boundary is not a new proxy: Auth decides which workload identity a bot acting under a role may issue; `tbot` identifies the local caller and delivers a credential; the receiver decides whether to trust and authorize the caller. See the pinned [resource schema](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/api/proto/teleport/workloadidentity/v1/resource.proto), [Auth issuer](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/lib/auth/machineid/workloadidentityv1/issuer_service.go) and [local endpoint](https://github.com/gravitational/teleport/blob/1283425b60ec5f60d509ba4c791183d452923ff7/lib/tbot/services/workloadidentity/workload_api.go). Match that division and the application-facing SPIFFE protocol, not Teleport's internal RPCs or entire policy language.

## User Need

A `payments-api` pod needs to call `ledger` as `spiffe://prod.example.org/payments/api`. Installing a connector or obtaining a valid bot certificate should not let another pod claim that identity. A ledger operator should be able to validate that identity with a standard library and a public trust bundle without trusting the cluster's user or host CA, hosting a relay, or calling Auth on every request.

## Design

### Ownership and trust boundary (REQ-001, REQ-004)

| Owner | Proposed change | Intentionally unchanged |
|---|---|---|
| Auth service and Auth client | Add versioned, authenticated operations for definition CRUD, issue by name/selection, and read public workload bundles. Administrative apply uses expected revisions. One explicitly configured, immutable trust domain per cluster. | Existing authenticated transport and public routing; no second Auth service, new public listener, or Kubernetes CRD. |
| `pw-rbac` | Add `workload_identity` resource and explicit `issue` action. Reuse role rules, label matching and deny precedence. | No new general predicate interpreter or implicit right to mint from read, write, impersonate or connect. |
| `pw-credentials` | Add one workload admission operation to `CredentialDerivation`, with distinct X.509/JWT purposes. Resolve the effective issuer grant from the accepted parent, not fields sent by the agent. | Existing bot identity, renewal/theft detection, delegation and absolute lifetime bounds. No generic signer RPC. |
| `pw-ca`, backend and audit | Add workload-only X.509 signer and JWT signer with distinct sealed keys, public bundles, rotation state and release records. Share existing persistence and supervised rotation machinery, not key material. | Existing cluster TLS/SSH authorities, app JWTs, recovery keys, signing algorithms and verifier trust stores. |
| Connector and operator CLI | Add an opt-in local Workload API service to the existing connector; expose bot lifecycle, definition apply/inspect, bundle export and issuance diagnostics in the existing admin tooling. | Existing binaries/images and TCP forwarding. Agent does not become a CA; chart install does not create bot privileges. |

**Flow:** The operator binds a bot to a role and its pod enrollment policy. A workload opens the pod-local Unix socket. The connector checks the socket peer, then presents its delegated credential, Kubernetes evidence and the requested credential parameters to Auth. Auth verifies the bot, role, definition and evidence before signing. The connector returns the credential over that same connection. `payments-api` calls `ledger` directly; ledger validates the credential **and separately allows the exact caller for its operation**. A valid certificate from this trust domain is not a blanket allow. An existing connector→relay application route can coexist but is not evidence about the originating process.

### Fresh-install default (REQ-001, REQ-002, REQ-004, REQ-005)

On first cluster initialization, **enable the Auth workload issuer unless the operator explicitly disables it**. The installer requires an operator-selected canonical trust domain when the issuer is enabled. Reject a missing or invalid domain before creating keys; do not derive it from proxy DNS, the Kubernetes ServiceAccount issuer, or a shared chart default. An explicit opt-out needs no domain and creates no workload keys.

Auth records the bootstrap choice durably. When enabled, it pins the domain and provisions one shared pair of purpose-specific signers. This makes Auth capable of issuing both profiles; **it authorizes no workload**. Install no example definitions, bots, ServiceAccount bindings, `issue` grants, verifier trust or sidecar sockets by default. Once an operator supplies a reviewed enrollment binding, definition and scoped role, an eligible workload can obtain an SVID without a second cluster-wide enable switch.

Apply this default only when creating new cluster authority on an empty backend. There are no existing installations to migrate. Restart, Helm upgrade, reinstall against a retained volume, adding a replica, and explicit restore are not first installation. They honor the recorded domain, opt-out and drain state; absence of a signer or bootstrap record in a populated backend is not permission to create one. Concurrent first starts must converge on one choice and one signer set; replicas with conflicting configuration must fail closed.

### Resource, permission and recipient (REQ-002)

The **definition** is an operator-owned resource: its labels classify it for RBAC; its spec identifies a recipient and limits what is signed. A **bot instance** is an enrollment and renewal identity, not the application's SPIFFE ID. An **SVID** is the short-lived proof of that SPIFFE ID (a certificate or signed JWT), not a Pathwarden login, renewable bot credential, or authorization role.

```yaml
# Proposed native resource; not a Teleport manifest.
kind: workload_identity
version: v1
metadata:
  name: payments-api
  labels: {team: payments, environment: prod}
spec:
  spiffe_id: spiffe://prod.example.org/payments/api
  recipient:
    kubernetes: {issuer_profile: prod-k8s, namespace: payments, service_account: api}
    unix_uid: 10001
  x509: {max_ttl: 15m}
  jwt: {max_ttl: 5m, audiences: [ledger]}
```

```yaml
# Proposed rule in the bot's permitted payments-issuer role, not the receiver's ACL.
resources: [workload_identity]
actions: [read, issue]
labels: {team: payments, environment: prod}
```

- Named issuance requires `read` and `issue` on the **same definition**. Selector issuance additionally requires `list`; filter the result to readable, issuable resources. An explicit `issue` rule must itself match the resource and its labels under the one delegated issuer role. Denies in the effective policy always win. Unlike Teleport's `workload_identity_labels` plus resource verbs, no parallel selector language is introduced. Read/list-only and existing roles receive no issuance rights on upgrade.
- Start with immutable absolute SPIFFE IDs, exact-match selector queries and one mandatory conjunctive recipient rule. Reject empty recipient rules, duplicate SPIFFE IDs across definitions (transactional unique index), foreign trust domains, invalid/noncanonical paths, root IDs, unknown attributes, expressions and ambiguous wildcard grants. No name/ID override by the caller. Label reads can use normal RBAC; an issuance rule requires explicit nonempty literal labels. Bounded selection: at most 16 eligible definitions; fail rather than return an accidental partial set. Unknown and unauthorized names are indistinguishable to an issuer.
- Changing a selector label, recipient, audience, grant or role changes who can obtain credentials. Restrict such mutations to dedicated security administrators; authorize both old and proposed resource scope, with durable audit. Issuer bots cannot edit definitions, roles, join rules or their own permission ceilings. Definition name and SPIFFE ID are immutable; retire by deletion and review recreation as new authority. A rename does not invalidate delivered SVIDs.
- Attenuation is an intersection: permitted bot role ∩ explicitly requested delegated role ∩ current matching RBAC ∩ verified recipient ∩ requested profile/audience ∩ lifetime and lock constraints. Do not combine issuance from role A with labels from role B. A valid bot entitled to `payments-api` cannot obtain `ops/admin`, a JWT for `payroll`, or a new cluster access credential through this surface.

### Enrollment and local delivery (REQ-002, REQ-003, REQ-005)

1. An admin provisions a bot and allowed role, and a bot-specific join binding to a reviewed Kubernetes issuer, namespace and service account. On first join Auth pins the signed pod UID and service account UID to the new instance and checks key possession. A disjoint bot join target and audience prevent a relay join token or projected assertion from selecting a bot by name. Preserve existing token joins for TCP; those tokens alone cannot attest a workload. One active enrollment per binding+pod UID; retries are idempotent and a stolen/revoked instance cannot simply rejoin. Revoke the bot/binding to prevent replacement pods enrolling; controlled recovery creates a new enrollment after administrative review.
2. Run the existing connector image as a sidecar in a dedicated application pod. Mount an agent-only projected token with the issuance audience (distinct from join), separate agent-only identity state, and a pod-private socket directory shared only with the intended consumer. Publish `SPIFFE_ENDPOINT_SOCKET=unix:///run/pathwarden/spiffe.sock` to the consumer. It gets neither the agent credential nor the projected proof. Do not share identity state across replicas. The standalone connector Service remains a TCP forwarder, not a network Workload API. No DaemonSet, host socket, pod TCP port or `ClusterIP` for key delivery.
3. Linux socket permissions and `SO_PEERCRED` check the kernel-observed effective UID of the connecting peer; refuse root, unrecognized UIDs and missing peer evidence. Pin the UID and pod binding for that connection; a client-supplied UID, PID, label, gRPC header or SPIFFE ID is never an attestation. Auth verifies a fresh, signed, pod-bound Kubernetes assertion against pinned issuer keys, audience, times, namespace, service account name/UID and pod UID. Compare it with the instance enrollment and definition; the trusted agent vouches only for the local peer check. Recheck on each issue/refresh. Offline Kubernetes verification does **not** prove that the pod still exists: cap validity by the assertion expiry and describe this delay on revocation.
4. This attests a **pod plus local UID**, not an individual executable, container image or process. Another process with the same UID and socket access is indistinguishable. Require admission/RBAC controls over pod specs, exec/debug, privileged containers, host mounts, token requests and SA impersonation; the node, sidecar and Kubernetes signer are trusted. Reject unsupported deployment profiles rather than pretending a shared standalone connector can attest remote clients.
5. Use the standard [Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) and its required `workload.spiffe.io: true` metadata. Implement `FetchX509SVID`, `FetchX509Bundles`, `FetchJWTSVID`, `FetchJWTBundles` and `ValidateJWTSVID`. Credential fetch returns only this peer's eligible identities; X.509 keys are generated and held in agent memory, delivered as PKCS#8 only to the authorized peer. Bundle/validation-only consumers need an admitted local peer but no issue grant. Validation checks a configured receiver audience, local trust domain, key, algorithm, expiry and caller-specified expected audience; it never grants application access. Follow protocol errors, cancellation and complete replacement snapshots, not incremental appends. Close a stream when no eligible identity remains. Rate-limit by bot/peer, cap concurrent streams and request sizes, and avoid logging tokens, PEM or keys.

### Admission, signing and verification (REQ-001, REQ-003, REQ-004)

**One authority decision in Auth.** The [delegation code](../../crates/credentials/src/delegate.rs) clears bot fields in derived identities. Do not infer bot provenance from an impersonated username. Extend the accepted delegation record with an issuer-only, nonrenewable grant binding child fingerprint, parent operation, bot name/instance/generation, effective role, enrolled pod binding and absolute expiry. Resolve it through [source provenance](../../crates/credentials/src/source.rs) on the authenticated channel. Generic impersonated certs, browser users, relays, SVIDs and app JWTs are not issuer grants. Renewal/replacement of the parent requires a fresh grant for its current generation.

Extend [credential admission](../../crates/credentials/src/authority.rs) rather than signing in an HTTP handler. Persist a canonical request digest (parent, definition revision, format, CSR public-key fingerprint or JWT audience set, evidence fingerprint, expiry and operation ID). Check bot/instance, role, definition, unique ID binding, join profile, lock state and active signer revisions; condition final release on them still matching. On conflict re-evaluate, never release a result from an obsolete decision. Sign within existing protected custody. Release only after the guarded backend commit and durable audit acceptance. Same operation/different digest is rejected; exact retry requires current authorization and a still-valid result. Store only a short-lived **sealed** recoverable result when replay requires returning the identical signed bytes. Discard unpublished signatures. No raw projected proofs, bearer JWTs or private keys in audit, traces or plaintext admissions. The X.509 private key never goes to Auth.

| Profile | Signed content and verifier contract |
|---|---|
| X.509-SVID | Validate CSR signature and approved public key; Auth constructs the leaf, not the CSR. Exactly one canonical SPIFFE URI SAN, no caller DNS/IP/cluster principals, `CA=false`, critical digital-signature key usage, both TLS client/server EKUs, and critical SAN if the subject is empty. Peer verifies the workload-only chain, validity, leaf constraints, exact trust domain and expected peer ID. Profile: [X.509-SVID](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md). |
| JWT-SVID | Dedicated P-256/ES256 signing key and nonreused `kid`; validated canonical `sub`, nonempty requested `aud` subset of the definition's exact allow-list, `exp`; default to one service-specific audience. Verifier pins algorithm, selects only this domain's workload JWT key, and checks its own audience. No cluster/app roles or impersonation claims. Never accept an app JWT, projected SA token or OIDC login token here. Profile: [JWT-SVID](https://github.com/spiffe/spiffe/blob/main/standards/JWT-SVID.md). |

Proposed maximum lifetimes: 15 minutes X.509, 5 minutes JWT. Effective expiry is the earliest of the requested/definition maximum, those cluster ceilings, evidence expiry, parent/grant expiry and signer validity. No positive grace beyond absolute authority expiry. Refresh before expiry with jitter; refuse if insufficient valid time remains. A JWT is a bearer credential: use authenticated encrypted transport to the receiver. A copied JWT can be replayed at its audience until expiry; no claim of per-use audit.

**Cryptography is a release decision, not a configuration fallback.** Apply [OKF-V8S45VSV3ESA](../../canon/greenfield-cryptography/requirements.md) to native private X.509: ML-DSA-87 workload CA and generated X.509 keys/signatures, existing sealing policy. Neither a classical leaf nor importing the external deployment's CA is a transparent fallback. Prove parsing, PKCS#8 handling, chain validation **and a real two-way TLS handshake** with the declared stock SDK/runtime versions. If unsupported, X.509 interoperability remains blocked; a separately identified JWT-only preview is not full Workload API qualification. Altering private-PKI policy requires separate approval.

### Rotation, loss and rollback (REQ-003, REQ-004, REQ-005)

- Initialize purpose-specific keys once with backend compare-and-swap. Replicas share sealed issuer state, not independent per-pod roots. Export public verification material through authenticated Auth/CLI and the pod socket; bootstrap verifier trust through an administrator-controlled channel. Publish a SPIFFE bundle with domain-bound `x509-svid` and `jwt-svid` authorities, no private fields. No automatic discovery or trust of a foreign bundle.
- Rotation: durably publish next public key → wait for managed bundle observers to acknowledge the new revision (external verifiers need a documented refresh window) → switch signing atomically → retire previous trust after the last possible old credential expiry plus bounded clock skew. Reuse the CA phase/fencing machinery with independent purposes. Disconnected external verifiers can reject new credentials or continue trusting stale keys; freshness is a verifier obligation, not something Auth can enforce remotely.
- A committed lock, deleted definition, removed role or changed binding prevents **new release** on either Auth replica. The connector stops delivery on monitor discontinuity and closes affected streams; require a fresh snapshot before resuming. Give managed streams a 30-second renewable freshness lease to bound undetected partitions; loss of continuity observed sooner invalidates immediately. No cached new delivery while disconnected. Already delivered SVIDs remain usable at independent verifiers until expiry or trust removal; a third-party application must bound existing sessions itself. Emergency signer compromise requires distributing a replacement bundle and explicitly removing the compromised key, not waiting for ordinary overlap.
- Upgrade all serving replicas before explicitly enabling a previously disabled issuer. Disabling stops new issuance without deleting trust needed to validate outstanding credentials; keep bundle distribution until the last expiry. Before downgrading to a version unaware of the feature, disable, drain and remove relying-party trust. Restore must validate the independently retained checkpoint and remain drained until authorized resume. If current high-water marks cannot be established, fence the old issuer, replace trust and re-enroll; never re-bootstrap it as a fresh install.

### Operator migration (REQ-005)

| Teleport input | Pathwarden treatment |
|---|---|
| Bot and impersonable roles | Recreate a bot with a narrow role and dedicated enrollment binding. Enroll fresh; do not copy bot state, token, CA keys, role wildcards or CA pins. Admin can inspect instance generation, last renewal and locks; reset requires revoke/re-enroll, not editing a counter. |
| `workload_identity` metadata, labels and SPIFFE ID | Map literal IDs/labels and exact Kubernetes selectors into a reviewed definition. Explicitly configure the trust domain; never derive it from proxy DNS. Disable or reject unmapped rules, templates, dynamic traits, multi-domain references or empty upstream allow conditions. |
| Resource verbs and `workload_identity_labels` | Translate them together into label-scoped rules. Grant `issue` explicitly only to approved roles. Add `list` only for label selection. Simulate positive and negative examples before applying; a dropped deny or unsupported condition blocks import. |
| `tbot` workload API output | Replace with an opt-in sidecar and private volume in the consuming deployment. Preserve the SPIFFE endpoint env convention. File destinations, SDS, arbitrary attestors, OIDC discovery and federation are not in this profile. No source YAML or upstream CLI drop-in claim. |
| Verifiers and live traffic | Inventory each peer ID, audience, runtime and bundle update path. Canary with a new domain where feasible. If retaining the same logical domain during cutover, configure explicit time-bounded dual trust at verifiers: both roots can impersonate **any** ID in that domain. Avoid overlap unless both issuers and every verifier are under common control. Test a deny and retire old trust explicitly. Never silently merge domains. |

### Qualification required before enabling (REQ-001 through REQ-005)

| Real deployment or test | Required observation |
|---|---|
| Fresh installation, no enable flag | With a valid explicit domain, start two replicas against an empty backend. Observe one pinned domain and signer set, no workload grants or sockets, and denial before provisioning. After authorizing one workload, obtain both an X.509-SVID and an audience-bound JWT-SVID; an unbound workload remains denied. Without a valid domain, installation fails without creating keys. |
| Opt-out and retained state | Fresh install with explicit opt-out succeeds without a domain or workload keys. Restart, upgrade and reinstall on the retained backend do not enable it. Verify that a missing signer on an initialized cluster is not regenerated by bootstrap, conflicting replicas cannot repin the domain, and restoring a drained issuer does not resume signing. |
| Two application pods, distinct SAs/UIDs, two Auth replicas; standard SPIFFE SDKs | `payments-api` and `ledger` get distinct expected IDs. Direct mTLS succeeds in both directions with an authorized peer policy. Ledger accepts a JWT for `ledger`; a second audience and a correctly signed but unlisted caller are rejected. No relay participates. Record SDK, TLS provider, algorithm, bundle and chart versions. |
| Enrollment and access matrix | Wrong pod UID/SA/issuer/audience/UID, static bot token alone, relay target, plain impersonated child, read-only/broad legacy role, conflicting deny, same-name foreign identity, duplicate ID and editing one's grant each produce no unauthorized SVID. Independent verifiers reject cluster TLS/app JWTs and vice versa. |
| Role and definition revisions | Pass **both** [policy revision checks](#wi11-policy-revision-checks) on the same candidate. |
| Authority races and outages | Lock mid-sign across replicas; fail audit commit; lose Auth pod before/after release; retry and collide operation IDs. No uncommitted or newly forbidden output, duplicate accepted event or stored plaintext credential. A surviving replica continues permitted issuance. |
| Lifecycle | Exercise rotation across restart, stale bundle and stale signer, stream cancellation, watch loss, expired evidence, emergency trust removal and fresh-pod replacement. Demonstrate offline residual acceptance only within documented limits under a compliant verifier; do not claim existing third-party sessions are killed. |
| Migration and regression | Render current cluster/connector charts with the feature off and confirm existing routes and grants are unchanged. With it on, verify mount, token audience and socket isolation in a real pod. Run existing scoped-bot TCP relay flow alongside the direct workload exchange. Unsupported migration inputs produce actionable diagnostics and no permissions. |

#### WI11 policy revision checks

Auth must not release a result under an obsolete role or definition revision. Qualify that rule with both checks below. Each covers four cases: change the role or the definition, independently, for X.509 or JWT. A pass in one check does not offset a failure in the other.

1. **Deterministic release boundary.** Use the candidate's Auth admission path, release and audit code, and PostgreSQL. The signing callback returns inert test bytes, not a credential. With unchanged policy, the caller must receive those bytes with exactly one accepted release event and one stored result. For the stale case, establish that the callback produced its result under the old revision of the exact policy key, then commit the edit before publication. Require a conflict on the changed authority, no returned bytes, and zero accepted release events and zero stored results for that operation. An early admission denial, a missing old-revision witness or a conflict on unrelated state does not pass.
2. **Sequential two-replica deployment.** On each Auth replica demonstrate allowed issuance, denial after a committed policy edit, and authorized issuance after recovery. Observe the committed change on both replicas before sending the next requests; no request needs to overlap a policy write. Denied operations must return no credential and have zero accepted release events and zero stored results. Each authorized operation must return the expected identity with one accepted release event and one result. An unaffected workload must continue to obtain its own credential. Use fresh enrollment where the role change invalidates the old grant.

Correlate the two checks to the same candidate using build and image digests. Record the profile, policy key and revisions, replica where applicable, operation IDs and outcomes; retain no credential material. Together these checks establish stale-publication rejection and deployed policy enforcement, **not** observation of a live mid-sign schedule. Missing evidence blocks qualification. Keep the WI11 results for their tested candidate; qualify the fresh-install default separately before shipping it.

## Constraints

One trust domain, static identity paths, Linux/Kubernetes, and a trusted sidecar per workload pod. Trusted administrators, nodes and workloads that legitimately receive private keys remain inside the security boundary. No claim of per-process isolation, immediate offline revocation, universal SDK compatibility or feature parity.

## Rationale

The portable boundary is the SVID and Workload API. Keeping policy, custody and audit in Auth preserves existing lifetime and HA guarantees without requiring applications to know anything about Pathwarden. Keeping the socket in the workload pod avoids treating a network caller as a local process.

## Alternatives

SPIRE would supply a mature issuer/agent but introduce a second authority and deployment lifecycle. Reusing the app JWT or TLS CA would conflate audiences and trust. A cluster-wide connector socket or proxy-only solution would authenticate the intermediary, not the intended workload. None satisfies the selected boundary.

## Accessibility

Operator workflows must work through the CLI without a graphical console. A denial identifies the failed stage to an authorized operator via an audit correlation ID without revealing a hidden definition to the requesting workload.

## Style Guidance

Reserve “enrolled” for a bot instance, “issued” for an SVID, and “authorized” for a specific action. Report issuer readiness, bundle revision, next expiry and loss of freshness separately from connector TCP health.

## Open Questions

The single-domain, sidecar-only trust boundary, explicit `issue` permission, static identity mapping and ML-DSA interoperability gate are approved for planning. Stock-client compatibility remains an empirical qualification item. This approval does not authorize activation or imply that the feature has shipped.

## Related Requirements

- OKF-0ZZE912W4J5F
- OKF-765QEJJMF2T2
- OKF-PTQZ2GNGT7Y7
- OKF-V8S45VSV3ESA
- OKF-WRJ7BBR19ECH
- OKF-YKP5C6BYEN42


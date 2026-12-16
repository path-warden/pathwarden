<!-- doc: landing -->
# Workload Identity

Identities for workloads and machines, and the short-lived credentials issued to them.

- [Get started](getting-started.md) — enrol one Kubernetes workload and prove it with an allowed and a denied mTLS request.
- [Bot identities](bot-identities.md) — enrolment against a binding, per-instance theft detection, revocation and re-enrolment.
- [Kubernetes ServiceAccount join](kubernetes-serviceaccount-join.md) — the secretless join, what the drills qualify, and the boundaries.
- [Native workload issuer](native-workload-issuer.md) — the in-cluster issuer and its trust domain.
- [X.509 and JWT credentials](x509-and-jwt-credentials.md) — the two profiles, their ceilings, and how to verify each correctly.
- [Workload API sidecar](workload-api-sidecar.md) — delivering credentials over a private socket inside the pod.
- [CI/CD pipelines](ci-cd.md) — bounded identities for jobs instead of long-lived tokens.
- [Signer rotation and restore](signer-rotation-and-restore.md) — rotating with an overlap, and distrust after a compromise.

## Three things that catch people out

**Registering is not issuing.** Creating an identity definition does not create a signer, issue a credential or provision a socket. Those are separate steps, so a registry full of definitions can coexist with nothing being issued.

**Verifying the chain is not verifying the identity.** For mTLS, the verifier must check the chain, the time **and the expected peer SPIFFE ID**. For a JWT, it must check the subject, the time **and the receiver audience**, with ES256 pinned rather than read from the header. Omitting the identity check means any credential in the domain is accepted.

**Credentials are minutes, not hours.** The JWT ceiling is five minutes and X.509 is fifteen, and both can expire sooner with the proof, grant, definition or signer behind them. A consumer that reads a credential once at startup will fail.

## Separate trust root

The workload authorities are not the cluster TLS or application JWT authorities. Bind the exported bundle, in the verifier's trusted configuration, to the **expected** local trust domain — not to whatever domain the bundle claims. Do not add these authorities to the cluster's other trust stores.

Disabling enrolment does not revoke credentials already delivered to offline verifiers. They expire on their own short schedule.

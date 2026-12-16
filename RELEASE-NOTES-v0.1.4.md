# Pathwarden v0.1.4 — draft

**Unreleased.** Native workload identity is disabled by default. Keep it disabled: the two-replica release qualification (WI11) is still open for both X.509 and JWT. The existing standalone TCP connector is a separate deployment mode.

### Changes in the candidate

- Kubernetes workloads can use a pod-private Unix socket to request X.509-SVIDs for mutual TLS or JWT-SVIDs for a configured audience. Auth checks the pod binding, the delegated issuer’s role and the workload definition. The receiving application still decides which peers and audiences it accepts.
- Operators can manage workload definitions, inspect or lock bot instances, export public trust bundles and preflight a Teleport workload configuration before granting issuance. Importing a read-only role does not grant `issue`.
- Building the connector from source now requires `protoc` and its standard Protobuf includes (`protobuf-compiler` on Debian/Ubuntu). Running a prebuilt connector does not.

### Qualification and limits

On the post-lock Auth candidate, both replicas denied X.509 and JWT requests under an explicit issuer-role deny, audited each denial and stored no result. Locking `payments-api` also blocked its refresh while unlocked `ledger` continued to refresh both profiles. These checks cover **new issuance**, not revocation of credentials already delivered to independent verifiers.

The [policy-change run](test/native-workload-issuer/evidence.md#superseded-signing-schedule-experiment-historical-not-qualified) did not establish which revision authorized its accepted X.509 request. The other three policy cases were not reached. Auth loss before and after release commit remains untested on this image, and earlier lifecycle and TCP passes are not same-candidate evidence. No v0.1.4 artifacts are advertised by this draft.

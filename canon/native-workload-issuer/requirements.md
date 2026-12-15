---
schema_version: 1
id: OKF-0ZZE912W4J5F
type: requirement
---

# Native workload issuer governed by Pathwarden Auth

## Problem

The operator selected the native issuer option in `docs/machine-workload-identity-assessment.md` and requested a design that follows the upstream machine/workload identity model without replacing Pathwarden's architecture. This records that direction for design. It does not approve a particular policy syntax, signing algorithm change, release, implementation plan or code. The SPIFFE Workload API was outside the original MVP in OKF-WRJ7BBR19ECH REQ-120 and OKF-NSD3GGT2AGZN; this is additive post-MVP scope, not a revision of the existing machine access contract.

## Requirements

- [REQ-001] Pathwarden Auth SHALL govern workload identity definitions, issuance authorization and native signing. A separately operated identity control plane MUST NOT be required.
- [REQ-002] The design MUST distinguish bot enrollment/role impersonation, authorization to issue a named or selected workload identity, and the relying party's authorization of a presented identity. Preserve independent checks on an issuer's permission and the recipient's verified evidence. Do not interpret a connector listener or a Kubernetes NetworkPolicy as issuance authority.
- [REQ-003] The design MUST cover short-lived X.509 and audience-bound JWT workload identities in one trust domain, delivered to authorized local workloads and usable by an independent verifier without routing peer traffic through Pathwarden. Separate workload trust from cluster TLS, application JWTs and credentials used for bot renewal.
- [REQ-004] The design MUST reuse existing Auth, RBAC, proof of possession, bot delegation, credential attenuation, audited release, sealed CA custody, storage and connector supervision where applicable. Preserve existing deployments, public proxy entry, app forwarding and release topology. Respect OKF-PTQZ2GNGT7Y7, OKF-765QEJJMF2T2, OKF-V8S45VSV3ESA and the offline verification limits of OKF-YKP5C6BYEN42.
- [REQ-005] The design MUST specify operator-controlled provisioning, an initial Kubernetes workload profile, scoped identity delivery, independent issuer rotation, observable bounds on revocation and failure, and evidence required before claiming interoperability. Identify migration mappings, unsupported inputs and where copying an upstream default would weaken Pathwarden policy.

## Success Metrics

The design separates authority, recipient identification and delivery; traces every material change to an existing module or a justified new seam; and defines positive and negative qualification for two real workload consumers, freshness, key rotation, compromise and HA. Document option selection and scope without claiming a shipped feature.

## Risks

Private-PKI algorithms may not be supported by stock workload SDKs. A shared bot, ambiguous selectors or weak caller evidence can disclose portable keys. Offline verification cannot retroactively invalidate delivered bearer tokens or close third-party connections. Fail closed and qualify these limitations rather than weakening the existing PKI.

## Assumptions

The first design targets a single cluster/trust domain and Kubernetes/Linux sidecars; general join providers, federation, arbitrary templates and enterprise integrations require separate qualification. Detailed design remains subject to explicit approval before implementation planning.

## Related Requirements

- OKF-765QEJJMF2T2
- OKF-PTQZ2GNGT7Y7
- OKF-V8S45VSV3ESA
- OKF-WRJ7BBR19ECH
- OKF-YKP5C6BYEN42

## Related Designs

- OKF-NSD3GGT2AGZN


---
schema_version: 1
id: OKF-V8S45VSV3ESA
type: requirement
---

# Greenfield cryptographic defaults

## Problem

New Pathwarden deployments need stronger private-PKI signature and key-establishment defaults. There are no active systems to migrate. This policy supersedes the TLS certificate signature portion of OKF-WRJ7BBR19ECH REQ-016 and the provider and group preference in OKF-7SZHGT6Q48A7. It does not replace external protocol requirements with private algorithm identifiers.

## Requirements

[REQ-001] Pathwarden SHALL use ML-DSA-87 for new private TLS CA and recovery certificates, signatures made by those authorities, and Pathwarden-generated cluster TLS credentials.

[REQ-002] Pathwarden-managed TLS clients SHALL prefer ML-KEM-1024, ahead of interoperable hybrid and classical alternatives.

[REQ-003] Pathwarden SHALL prefer AES-256-GCM with SHA-384 for TLS 1.3 and seal CA private keys with AES-256-GCM using a SHA-384-based KDF.

[REQ-004] Certificate issuance and verification SHALL retain the existing proof-of-possession, peer identity, trust, validity and authorization checks.

[REQ-005] For fresh clusters, the forwarded certificate limit in OKF-WRJ7BBR19ECH REQ-055 SHALL be 16 KiB DER instead of 4096 bytes. Receivers SHALL reject empty and oversized frames before allocating their payload.

## Success Metrics

A real private-PKI mutual TLS handshake, validation of a signed recovery trust view, and verification of a generated CSR demonstrate the supported signature paths. Unsupported algorithms or untrusted issuers do not bypass verification.

## Risks

Clients lacking ML-DSA certificate support may not authenticate. A changed sealing KDF cannot read prior-format ciphertext; no in-place conversion is promised. Negotiable fallbacks are not a strict CNSA profile.

## Assumptions

Fresh deployments only. External identity providers, operator-provisioned third-party credentials, SSH certificates and existing JOSE contracts are separate from the private TLS PKI. No LMS stateful signer or claim of NSA certification is required.

## Related Requirements

- OKF-7SZHGT6Q48A7
- OKF-WRJ7BBR19ECH


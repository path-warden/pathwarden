---
schema_version: 1
id: OKF-X3QNJA9E57VA
type: design
---

# Greenfield private PKI

## Context

OKF-V8S45VSV3ESA revises the private-PKI and group defaults in OKF-H9FD0BVT65FQ. Existing storage and credential migrations are out of scope.

## User Need

A fresh cluster can issue and consume ML-DSA-87 credentials without custom algorithms on the wire.

## Design

Use rcgen with AWS-LC to create RFC 9881 ML-DSA-87 private cluster and recovery CAs, generated leaf keys, and enrollment requests. Recovery trust-view signatures use the same algorithm and anchor as the recovery authority. Check the enrolled key algorithm before signature verification and verify CSR possession before issuance. Preserve the restrictions on caller-supplied attributes. Use rustls 0.23.44 or newer with AWS-LC signing and verification; prefer ML-KEM-1024 then X25519MLKEM768, with existing classical alternatives. Prefer TLS_AES_256_GCM_SHA384 and retain ring record protection. Use HKDF-SHA-384 with AES-256-GCM to seal new CA keys.

For REQ-005, senders and receivers share one 16 KiB DER limit. The existing four-byte length prefix and peer authentication are unchanged; receivers check both bounds before allocating a buffer.

## Constraints

Preserve certificate chain, name, purpose, expiry, ALPN and mTLS validation; do not substitute a classical credential on failure. Do not interpret trust-view bytes or certificates in a private format. Leave ES256 JOSE and release contracts (OKF-S6BQCE09D07J), Ed25519 SSH, and externally provisioned credentials unchanged.

## Rationale

Certificate signatures, handshake signatures and key establishment are independent. Qualify the private PKI with actual signatures, not just TLS registry constants. The TLS cipher suite selects the transcript hash, not the CA algorithm.

## Alternatives

LMS requires durable one-time signer state and is for software/firmware signatures. Neither LMS nor a blanket SHA-256 substitution is appropriate for the cluster PKI.

## Accessibility

TLS clients must support ML-DSA to use the private hierarchy. Public Web PKI and third-party signing policies are independent.

## Style Guidance

Select cryptography through supported library APIs. Keep signature acceptance bound to trusted keys, never just peer-provided metadata.

## Open Questions

None for this fresh-deployment scope. This design does not assert CNSA or FIPS compliance.

## Related Requirements

- OKF-S6BQCE09D07J
- OKF-V8S45VSV3ESA


---
schema_version: 1
id: OKF-7SZHGT6Q48A7
type: requirement
---

# Hybrid TLS key establishment

## Problem

This scoped exception to OKF-WRJ7BBR19ECH (REQ-119) permits an additional TLS crypto provider solely for hybrid key establishment. REQ-014 and REQ-016 remain unchanged.

## Requirements

[REQ-001] When both peers support X25519MLKEM768, Pathwarden-managed TLS 1.3 endpoints SHALL prefer that group.

[REQ-002] When the peer supports only classical groups, the TLS endpoint SHALL negotiate under the existing classical policy.

[REQ-003] The TLS endpoint SHALL preserve its existing certificate verification, client-authentication and ALPN policies.

## Success Metrics

Negotiated-group checks distinguish a hybrid handshake from a successful classical fallback; untrusted credentials still fail.

## Risks

A build that enables multiple rustls providers can make provider selection ambiguous. Hybrid client key shares also increase ClientHello size.

## Assumptions

No changes to SSH key exchange, certificate or JWT signatures, SAML algorithm policy, or CA key storage are required.

## Related Requirements

- OKF-WRJ7BBR19ECH


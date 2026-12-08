---
schema_version: 1
id: OKF-H9FD0BVT65FQ
type: design
---

# Hybrid TLS provider

## Context

Implement OKF-7SZHGT6Q48A7 without changing CA keys or certificate policy. Use the rustls AWS-LC implementation of X25519MLKEM768 for hybrid key establishment only; ring continues to provide the existing classical groups, cipher suites and certificate operations.

## User Need

Protect session keys against capture now and decryption later, without locking out unupgraded clients.

## Design

Share a provider factory across Pathwarden's TLS builders. Prepend X25519MLKEM768 to ring's ordered groups. Install this policy at process startup in executables that use TLS so clients that consult the process default also use the hybrid group. Use explicit providers in library TLS builders; enabling two providers must not make provider resolution ambiguous.

## Constraints

Check the negotiated group over authenticated TLS, classical fallback with either peer classical-only, preserved ALPN, and rejection of an untrusted credential.

## Rationale

Using rustls's existing hybrid group avoids implementing a KEM or combining shared secrets in application code. Older peers can still negotiate the same classical groups.

## Alternatives

Switching the entire TLS provider would change more than key establishment. Requiring ML-KEM without fallback would exclude classical clients.

## Accessibility

No user interface or credential enrollment changes.

## Style Guidance

Keep the group ordering in the shared provider, not in individual services.

## Open Questions

None for the approved default. Requiring hybrid-only peers or issuing post-quantum credentials would need separate requirements.

## Related Requirements

- OKF-7SZHGT6Q48A7

